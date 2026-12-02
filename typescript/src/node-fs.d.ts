// `FileStateStore` is the only place the SDK touches Node, and it loads `node:fs/promises` on first use so the
// package still runs on edge runtimes. The module is described here so the build needs no `@types/node`.
declare module "node:fs/promises" {
  export function mkdir(path: string, options: { recursive: boolean; mode?: number }): Promise<unknown>;
  export function writeFile(path: string, data: string, options: { flag: string }): Promise<void>;
  export function readFile(path: string, encoding: "utf8"): Promise<string>;
  export function readdir(path: string): Promise<string[]>;
  export function link(existingPath: string, newPath: string): Promise<void>;
  export function unlink(path: string): Promise<void>;
  export function stat(path: string): Promise<{ mtimeMs: number }>;
}
declare module "node:fs/promises" {
  export function rename(from: string, to: string): Promise<void>;
}
declare module "node:process" {
  export const pid: number;
  export function kill(pid: number, signal: number): boolean;
}
