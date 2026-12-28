ALTER TABLE hivepost_app_ref_catalog.entries
    ADD COLUMN priority SMALLINT NOT NULL DEFAULT 0 CHECK (priority BETWEEN 0 AND 5);
