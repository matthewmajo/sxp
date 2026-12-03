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
declare module "node:fs/promises" {
  export function realpath(path: string): Promise<string>;
  export function lstat(path: string): Promise<{isSymbolicLink():boolean; isDirectory():boolean; isFile():boolean}>;
  export function readFile(path: string): Promise<Uint8Array<ArrayBuffer>>;
}
declare module "node:path" {
  export function resolve(...parts: string[]): string;
  export function relative(from:string,to:string):string;
  export function dirname(path:string):string;
  export function basename(path:string):string;
  export function join(...parts:string[]):string;
  export function isAbsolute(path:string):boolean;
  export const sep: string;
}
declare module "node:process" {
  export const argv: string[];
  export let exitCode: number;
  export const stdin: AsyncIterable<Uint8Array> & {isTTY?:boolean};
  export const stdout: {write(value:string):unknown};
  export const stderr: {write(value:string):unknown};
  export function cwd(): string;
}
declare module "node:crypto" {
  export function createHmac(algorithm: string, key: Uint8Array): {update(s: string): {digest(format: "hex"): string}};
  export function createHash(algorithm:string): {update(s:string):{digest(format:"hex"):string}};
}
declare module "node:process" {
  const process: {exitCode:number};
  export default process;
}
declare module "node:readline/promises" {
  export function createInterface(options:{input:unknown;output:unknown}):{question(prompt:string):Promise<string>;close():void};
}
