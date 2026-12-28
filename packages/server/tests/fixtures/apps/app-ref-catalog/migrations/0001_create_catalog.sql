CREATE TABLE hivepost_app_ref_catalog.categories (
    workspace_id TEXT NOT NULL,
    id TEXT NOT NULL CHECK (id ~ '^cat_[0-9a-f]{16}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, id)
);

CREATE UNIQUE INDEX categories_workspace_name_ci_idx
    ON hivepost_app_ref_catalog.categories (workspace_id, lower(name));

CREATE TABLE hivepost_app_ref_catalog.entries (
    workspace_id TEXT NOT NULL,
    id TEXT NOT NULL CHECK (id ~ '^ent_[0-9a-f]{16}$'),
    category_id TEXT NOT NULL,
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 160),
    body TEXT NOT NULL CHECK (char_length(body) <= 10000),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published')),
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, id),
    FOREIGN KEY (workspace_id, category_id)
        REFERENCES hivepost_app_ref_catalog.categories (workspace_id, id) ON DELETE RESTRICT
);

CREATE INDEX entries_workspace_category_idx
    ON hivepost_app_ref_catalog.entries (workspace_id, category_id);
