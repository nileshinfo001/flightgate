-- Blast-radius snapshot recorded with an approve or deny. Existing audit rows stay valid.

ALTER TABLE audit_trace ADD COLUMN blast_radius_json TEXT;
