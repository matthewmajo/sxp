// A filesystem bakery lock. Each contender owns a unique exclusive-create file.
// Renaming its choosing marker publishes its ticket atomically. A reaper can
// only unlink the exact abandoned ticket, never a successor's lock.
export async function withStateLock<T>(directory: string, run: () => Promise<T>): Promise<T> {
  const fs = await import("node:fs/promises");
  const { pid, kill } = await import("node:process");
  await fs.mkdir(directory, { recursive: true, mode: 0o700 });
  const owner = pid + "." + crypto.randomUUID();
  let path = directory + "/lock." + owner + ".0";
  await fs.writeFile(path, "", { flag: "wx" });
  const tickets = async () => {
    const entries = [];
    for (const name of await fs.readdir(directory)) {
      const match = /^lock\.(\d+)\.([\da-f-]+)\.(\d+)$/.exec(name);
      if (!match) continue;
      const id = match[1] + "." + match[2];
      if (id === owner) continue;
      if (+match[1] !== pid) {
        try { kill(+match[1], 0); } catch (err) {
          if ((err as {code?: string}).code === "ESRCH") {
            await fs.unlink(directory + "/" + name).catch(() => undefined);
            continue;
          }
        }
      }
      entries.push({ id, number: Number(match[3]) });
    }
    return entries;
  };
  try {
    const number = 1 + (await tickets()).reduce((n, t) => Math.max(n, t.number), 0);
    const published = directory + "/lock." + owner + "." + number;
    await fs.rename(path, published);
    path = published;
    const deadline = Date.now() + 10_000;
    while ((await tickets()).some(t => t.number < number || (t.number === number && t.id < owner))) {
      if (Date.now() >= deadline) throw new Error("StateStore lock timed out");
      await new Promise(resolve => setTimeout(resolve, 5));
    }
    // The shared wx lock is the final exclusion point. Election serializes
    // stale-owner recovery, including a crash between create and writing its PID.
    const lock = directory + "/state.lock";
    while (true) {
      try {
        await fs.writeFile(lock, owner, {flag:"wx"});
        break;
      } catch (err) {
        if ((err as {code?: string}).code !== "EEXIST") throw err;
      }
      let previous: string;
      try { previous = await fs.readFile(lock,"utf8"); }
      catch (err) { if ((err as {code?:string}).code === "ENOENT") continue; throw err; }
      if (previous === "" || !(await tickets()).some(t => t.id === previous)) {
        await fs.unlink(lock);
        continue;
      }
      if (Date.now() >= deadline) throw Error("StateStore lock timed out");
      await new Promise(resolve => setTimeout(resolve, 5));
    }
    try { return await run(); } finally { await fs.unlink(lock); }
  } finally {
    await fs.unlink(path);
  }
}
