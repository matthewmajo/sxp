"""Pass a psycopg connection factory. Initialize the table once per database."""
import json
from transactional import DocumentStore


class PostgresStore(DocumentStore):
    def __init__(self, connect, tenant):
        self.connect, self.tenant = connect, tenant
        with connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS sxp_state (tenant text PRIMARY KEY, data jsonb NOT NULL)")
            conn.execute("INSERT INTO sxp_state VALUES (%s, '{}') ON CONFLICT DO NOTHING", (tenant,))

    def transaction(self, change):
        with self.connect() as conn:
            (entries,) = conn.execute("SELECT data FROM sxp_state WHERE tenant=%s FOR UPDATE", (self.tenant,)).fetchone()
            result = change(entries)
            conn.execute("UPDATE sxp_state SET data=%s::jsonb WHERE tenant=%s", (json.dumps(entries), self.tenant))
            return result
