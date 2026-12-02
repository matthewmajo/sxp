"""Pass a redis-py client backed by a durable, noeviction Redis deployment."""
import json
from redis.exceptions import WatchError
from transactional import DocumentStore


class RedisStore(DocumentStore):
    def __init__(self, client, tenant):
        self.client, self.key = client, "sxp-state:" + tenant

    def transaction(self, change):
        for _ in range(32):
            with self.client.pipeline() as pipe:
                try:
                    pipe.watch(self.key)
                    entries = json.loads(pipe.get(self.key) or "{}")
                    result = change(entries)
                    pipe.multi()
                    pipe.set(self.key, json.dumps(entries))
                    pipe.execute()
                    return result
                except WatchError:
                    continue
        raise TimeoutError("Concurrent updates exhausted Redis transaction retries")
