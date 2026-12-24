"""Redpanda (Kafka API) client basics: client settings, topic creation, and the producer wrapper
(ADR-005, ADR-139, ADR-141; DATA_MODEL §20.6, §20.16).

No database access and no transaction of any kind live here (AGENTS.md: no network call inside an
open database transaction; the producer is idempotent, not transactional). The consumer base and
the DLQ writer (M6-04) join this package.
"""
