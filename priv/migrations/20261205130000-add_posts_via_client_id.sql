--- migration:up
ALTER TABLE posts
    ADD COLUMN via_client_id TEXT;

ALTER TABLE posts
    ADD CONSTRAINT posts_via_client_id_check
        CHECK (
            via_client_id IS NULL
            OR (
                via_kind IS NOT NULL
                AND btrim(via_client_id) <> ''
                AND char_length(via_client_id) <= 512
            )
        );

CREATE INDEX idx_posts_user_via_client_id
    ON posts (user_id, via_client_id, id DESC)
    WHERE via_client_id IS NOT NULL;

--- migration:down
DROP INDEX IF EXISTS idx_posts_user_via_client_id;

ALTER TABLE posts
    DROP CONSTRAINT IF EXISTS posts_via_client_id_check;

ALTER TABLE posts
    DROP COLUMN IF EXISTS via_client_id;

--- migration:end
