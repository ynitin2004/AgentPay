-- Merchant simulator store, schema version 1 (DATA_MODEL §19.14, ADR-116, ADR-131).
--
-- Applied by `python -m apps.merchant_simulator migrate` as the `merchant_simulator` role, in one
-- transaction, after `infra/postgres/bootstrap-simulator.sh` has created the database, the role
-- and the `simulator` schema. Every statement is idempotent so `migrate` can be re-run. The
-- version row is written by the migrate command (apps/merchant_simulator/schema.py), which also
-- refuses to run this file against a database at another version.
--
-- Simulation only: these rows describe synthetic purchases; no money moves anywhere.

CREATE TABLE IF NOT EXISTS simulator.schema_version (
  singleton   boolean     NOT NULL DEFAULT true,
  version     integer     NOT NULL,
  applied_at  timestamptz NOT NULL,
  CONSTRAINT schema_version_pkey PRIMARY KEY (singleton),
  CONSTRAINT schema_version_one_row CHECK (singleton),
  CONSTRAINT schema_version_positive CHECK (version >= 1)
);

CREATE TABLE IF NOT EXISTS simulator.executions (
  execution_id         uuid        NOT NULL,
  merchant_id          text        NOT NULL,
  amount_minor         bigint      NOT NULL,
  currency             char(3)     NOT NULL,
  outcome              text        NULL,      -- NULL while only transient answers were given
  simulator_reference  text        NULL,
  decline_code         text        NULL,
  effect_count         smallint    NOT NULL,  -- 1 only for SUCCEEDED
  request_count        integer     NOT NULL,
  first_seen_at        timestamptz NOT NULL,
  recorded_at          timestamptz NULL,
  CONSTRAINT executions_pkey PRIMARY KEY (execution_id),
  CONSTRAINT executions_reference_key UNIQUE (simulator_reference),
  CONSTRAINT executions_outcome_valid CHECK (outcome IN ('SUCCEEDED', 'DECLINED')),
  CONSTRAINT executions_recorded_iff CHECK ((outcome IS NULL) = (recorded_at IS NULL)),
  CONSTRAINT executions_success_shape CHECK (
      (outcome IS NOT DISTINCT FROM 'SUCCEEDED') = (simulator_reference IS NOT NULL)
      AND effect_count = CASE WHEN outcome = 'SUCCEEDED' THEN 1 ELSE 0 END),
  CONSTRAINT executions_decline_shape CHECK (
      (outcome IS NOT DISTINCT FROM 'DECLINED') = (decline_code IS NOT NULL)
      AND (decline_code IS NULL OR decline_code = 'SIMULATED_DECLINE')),
  CONSTRAINT executions_amount_range CHECK (amount_minor BETWEEN 1 AND 9007199254740991),
  CONSTRAINT executions_currency_valid CHECK (currency IN ('INR', 'USD')),
  CONSTRAINT executions_request_count_positive CHECK (request_count >= 1)
);

-- The binding is fixed at the first call, and a stored outcome is final: afterwards only
-- request_count may change, and only upwards. This is what makes a replay safe to answer from
-- the row (SM-1): no code path can turn a recorded DECLINED into a SUCCEEDED or add an effect.
CREATE OR REPLACE FUNCTION simulator.executions_outcome_final() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
  IF (NEW.execution_id, NEW.merchant_id, NEW.amount_minor, NEW.currency, NEW.first_seen_at)
     IS DISTINCT FROM
     (OLD.execution_id, OLD.merchant_id, OLD.amount_minor, OLD.currency, OLD.first_seen_at) THEN
    RAISE EXCEPTION 'executions_outcome_final: the binding of execution % is immutable',
      OLD.execution_id USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.request_count < OLD.request_count THEN
    RAISE EXCEPTION 'executions_outcome_final: request_count of execution % cannot decrease',
      OLD.execution_id USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF OLD.outcome IS NOT NULL
     AND (NEW.outcome, NEW.simulator_reference, NEW.decline_code, NEW.effect_count,
          NEW.recorded_at)
         IS DISTINCT FROM
         (OLD.outcome, OLD.simulator_reference, OLD.decline_code, OLD.effect_count,
          OLD.recorded_at) THEN
    RAISE EXCEPTION 'executions_outcome_final: the outcome of execution % is final',
      OLD.execution_id USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER executions_outcome_final
  BEFORE UPDATE ON simulator.executions
  FOR EACH ROW EXECUTE FUNCTION simulator.executions_outcome_final();

CREATE TABLE IF NOT EXISTS simulator.scenarios (
  merchant_id      text        NOT NULL,
  outcome          text        NOT NULL,
  remaining_calls  integer     NULL,        -- `times`; NULL = until changed
  delay_ms         integer     NULL,
  updated_at       timestamptz NOT NULL,
  CONSTRAINT scenarios_pkey PRIMARY KEY (merchant_id),
  CONSTRAINT scenarios_outcome_valid CHECK (
      outcome IN ('SUCCESS', 'TRANSIENT', 'PERMANENT', 'TIMEOUT')),
  CONSTRAINT scenarios_remaining_range CHECK (remaining_calls BETWEEN 1 AND 1000),
  CONSTRAINT scenarios_delay_shape CHECK (
      (outcome = 'TIMEOUT') = (delay_ms IS NOT NULL)
      AND (delay_ms IS NULL OR delay_ms BETWEEN 1000 AND 120000))
);
