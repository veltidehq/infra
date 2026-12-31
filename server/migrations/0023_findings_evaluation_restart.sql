-- What must start again on a Machine, for all its old versions and its old kernel together. NULL when nothing must, and until the next
-- evaluation.
ALTER TABLE findings.evaluations ADD COLUMN restart jsonb;
