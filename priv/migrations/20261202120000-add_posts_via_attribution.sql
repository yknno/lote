--- migration:up
ALTER TABLE posts
    ADD COLUMN via_kind TEXT,
    ADD COLUMN via_label TEXT;

ALTER TABLE posts
    ADD CONSTRAINT posts_via_check
        CHECK (
            (via_kind IS NULL AND via_label IS NULL)
            OR (
                via_kind IN ('bot', 'app', 'mcp')
                AND (
                    via_label IS NULL
                    OR (btrim(via_label) <> '' AND char_length(via_label) <= 255)
                )
            )
        );

--- migration:down
ALTER TABLE posts
    DROP CONSTRAINT IF EXISTS posts_via_check;

ALTER TABLE posts
    DROP COLUMN IF EXISTS via_label,
    DROP COLUMN IF EXISTS via_kind;

--- migration:end
