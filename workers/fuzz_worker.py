import io
import json
import random
import threading

from PyQt6.QtCore import QThread, pyqtSignal

from services import fuzzer as F


class FuzzWorker(QThread):
    """
    Runs a fuzzing loop in a background thread: builds one message per tick,
    produces it to Kafka, and reports the result. The producer is created once
    for the run and flushed per message, so each tick's delivery result is
    known and no send is left in flight when the loop stops.

    Signals
    -------
    tick(dict)          — one attempted message (seq, mapping, content, result…)
    fatal(str)          — run could not start / producer died
    finished_run(dict)  — run ended (reason + final counters)
    """

    tick = pyqtSignal(object)
    fatal = pyqtSignal(str)
    finished_run = pyqtSignal(object)

    FLUSH_TIMEOUT = 5.0   # seconds to wait for each message's delivery

    def __init__(
        self,
        *,
        schema,
        schema_id: int,
        baseline: dict,
        targets: list,
        payloads: list,
        strategy: str,
        delay_ms: int,
        max_messages: int | None,
        broker: str,
        topic: str,
        tls_cfg: dict | None,
    ):
        super().__init__()
        self.schema = schema
        self.schema_id = schema_id
        self.baseline = baseline
        self.targets = targets
        self.payloads = payloads
        self.strategy = strategy
        self.delay_ms = max(0, int(delay_ms))
        self.max_messages = max_messages if (max_messages and max_messages > 0) else None
        self.broker = broker
        self.topic = topic
        self.tls_cfg = tls_cfg

        self._stop = threading.Event()
        self._rng = random.Random()
        self._orders = None          # per-field payload permutations (random strategy)
        self._parsed_schema = None   # cached fastavro schema (None once Avro is unavailable)
        self._avro_ok = True

    def stop(self):
        """Request a clean stop; the in-flight send finishes first."""
        self._stop.set()

    # ── config ───────────────────────────────────────────────

    def _build_conf(self) -> dict:
        conf = {
            "bootstrap.servers": self.broker,
            "acks": "all",
            "retries": 0,
            "delivery.timeout.ms": 15000,
        }
        if self.tls_cfg:
            conf["security.protocol"] = "SSL"
            ca = self.tls_cfg.get("ca_cert", "").strip()
            cert = self.tls_cfg.get("client_cert", "").strip()
            key = self.tls_cfg.get("client_key", "").strip()
            pw = self.tls_cfg.get("key_passphrase", "").strip()
            if ca:
                conf["ssl.ca.location"] = ca
            if cert:
                conf["ssl.certificate.location"] = cert
            if key:
                conf["ssl.key.location"] = key
            if pw:
                conf["ssl.key.password"] = pw
            if not self.tls_cfg.get("verify", True):
                conf["ssl.endpoint.identification.algorithm"] = "none"
        return conf

    # ── per-message build + encode ───────────────────────────

    def _assignment(self, m: int) -> dict:
        if self.strategy == F.STRATEGY_SAME:
            return F.assign_same(self.payloads, self.targets, m)
        if self.strategy == F.STRATEGY_SEQUENTIAL:
            return F.assign_sequential(self.payloads, self.targets, m)
        if self.strategy == F.STRATEGY_RANDOM:
            return F.assign_random(self.payloads, self.targets, self._orders, m)
        if self.strategy == F.STRATEGY_ONE_SEQUENTIAL:
            return F.assign_one_sequential(self.payloads, self.targets, m)
        return F.assign_one_random(self.payloads, self.targets, self._orders, m)

    def _encode(self, record: dict):
        """
        Encode the record. With a usable schema and no type mismatch the result
        is Confluent-framed Avro; if Avro encoding is impossible (a bypassed
        field, or fastavro unavailable) the record is sent as plain JSON.
        Returns (value_bytes, wire) where wire is "avro" or "json".
        """
        if self._avro_ok:
            try:
                import fastavro
                if self._parsed_schema is None:
                    self._parsed_schema = fastavro.parse_schema(dict(self.schema))
                buf = io.BytesIO()
                fastavro.schemaless_writer(buf, self._parsed_schema, record)
                wire = b"\x00" + int(self.schema_id).to_bytes(4, "big") + buf.getvalue()
                return wire, "avro"
            except ImportError:
                self._avro_ok = False          # no fastavro: JSON for the rest of the run
            except Exception:
                pass                           # type-mismatched field etc.: JSON for this one
        return json.dumps(record, ensure_ascii=False, default=str).encode("utf-8"), "json"

    # ── main loop ────────────────────────────────────────────

    def run(self):
        try:
            from confluent_kafka import Producer
        except ImportError:
            self.fatal.emit("confluent-kafka not installed — run: pip install confluent-kafka")
            return

        try:
            producer = Producer(self._build_conf())
        except Exception as exc:
            self.fatal.emit(f"producer init failed: {exc}")
            return

        # a full run gives every fuzzed field every payload line exactly once.
        # "per field" strategies vary all fields each message (len(payloads)
        # messages); "one field at a time" strategies fuzz one field per message
        # and circle through them (len(payloads) * field count messages).
        # both random strategies need one independent permutation per field.
        if self.strategy in (F.STRATEGY_RANDOM, F.STRATEGY_ONE_RANDOM):
            self._orders = F.random_orders(len(self.payloads), len(self.targets), self._rng)

        one_at_a_time = self.strategy in (F.STRATEGY_ONE_SEQUENTIAL, F.STRATEGY_ONE_RANDOM)
        full = len(self.payloads) * (len(self.targets) if one_at_a_time else 1)
        total = full if self.max_messages is None else min(full, self.max_messages)

        sent = errors = bypass_total = seq = 0
        reason = "stopped"

        try:
            while not self._stop.is_set() and seq < total:
                m = seq            # 0-based index of this message
                seq += 1
                mapping = self._assignment(m)
                record, bypasses = F.build_record(self.baseline, self.targets, mapping)
                bypass_total += len(bypasses)
                value, wire = self._encode(record)

                ok, err_text = self._produce_one(producer, value)
                if ok:
                    sent += 1
                else:
                    errors += 1

                self.tick.emit({
                    "seq": seq,
                    "ok": ok,
                    "error": err_text,
                    "wire": wire,
                    "mapping": F.mapping_to_str(mapping),
                    "content": json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str),
                    "bypasses": [(b.path, b.declared_type, b.raw) for b in bypasses],
                    "topic": self.topic,
                    "broker": self.broker,
                    "sent": sent,
                    "errors": errors,
                })

                # natural end: every fuzzed field has now had every payload once
                if seq >= total:
                    reason = "exhausted" if total >= full else "completed"
                    break

                # wait the delay, but wake immediately on stop
                if self._stop.wait(self.delay_ms / 1000.0):
                    reason = "stopped"
                    break
        except Exception as exc:
            self.fatal.emit(f"fuzzing loop error: {exc}")
            reason = "error"
        finally:
            try:
                producer.flush(5)
            except Exception:
                pass

        self.finished_run.emit({
            "reason": reason,
            "sent": sent,
            "errors": errors,
            "bypasses": bypass_total,
            "attempted": seq,
        })

    def _produce_one(self, producer, value: bytes):
        """Produce one message and wait for its delivery. Returns (ok, error_text)."""
        delivered = {}

        def _cb(err, msg):
            delivered["err"] = err

        try:
            producer.produce(self.topic, value=value, on_delivery=_cb)
            producer.flush(self.FLUSH_TIMEOUT)
        except BufferError as exc:
            return False, f"local queue full: {exc}"
        except Exception as exc:
            return False, str(exc)

        if "err" not in delivered:
            return False, "not acknowledged within timeout"
        if delivered["err"] is not None:
            return False, str(delivered["err"])
        return True, ""
