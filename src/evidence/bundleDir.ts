/**
 * Reading an evidence bundle's directory without ever leaving it.
 *
 * The directory is the one the caller names and nothing else is read: a bundle is FLAT, so every
 * entry is a regular file straight inside it, reached by a bare name that is checked to hold no
 * separator. A symbolic link, a sub-directory or any other kind of entry is never opened, and a file
 * is opened with `O_NOFOLLOW` and checked to be a regular file once open, so a link put in place
 * between the listing and the read is refused too. Names a bundle lists are untrusted text and the
 * caller never builds a path from anything but such a name.
 */

import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import { join, resolve } from "node:path";

/** Raised for a directory that cannot be read as a bundle at all; the caller reports it as an error. */
export class BundleDirectoryError extends Error {}

/** More entries than any bundle holds: a directory this big is not an evidence bundle. */
const MAX_ENTRIES = 1000;

type EntryKind = "file" | "symlink" | "other";

export interface DirectoryListing {
  /** The absolute path of the directory. */
  path: string;
  /** Every entry directly inside it, by name. */
  entries: Map<string, EntryKind>;
}

/**
 * Lists `directory`. Refuses a path that holds a NUL or a `..` segment, one that does not exist or is
 * not a directory, and one that is itself a symbolic link.
 */
export async function listBundleDirectory(directory: string): Promise<DirectoryListing> {
  if (directory.length === 0 || directory.includes("\0")) {
    throw new BundleDirectoryError("The directory path is empty or holds a NUL character.");
  }
  if (directory.split(/[\\/]+/).includes("..")) {
    throw new BundleDirectoryError("The directory path may not contain a '..' segment.");
  }
  const path = resolve(directory);
  let stat: Awaited<ReturnType<typeof lstat>>;
  try {
    stat = await lstat(path);
  } catch (error) {
    throw new BundleDirectoryError(`The directory could not be read: ${errorCode(error)}.`);
  }
  if (stat.isSymbolicLink()) {
    throw new BundleDirectoryError("The directory is a symbolic link; name the real directory.");
  }
  if (!stat.isDirectory()) throw new BundleDirectoryError("The path is not a directory.");

  let names: string[];
  try {
    names = await readdir(path);
  } catch (error) {
    throw new BundleDirectoryError(`The directory could not be listed: ${errorCode(error)}.`);
  }
  if (names.length > MAX_ENTRIES) {
    throw new BundleDirectoryError(
      `The directory holds more than ${MAX_ENTRIES} entries; an evidence bundle is a small flat directory.`,
    );
  }
  const entries = new Map<string, EntryKind>();
  for (const name of names.sort()) {
    try {
      const entry = await lstat(join(path, name));
      entries.set(name, entry.isSymbolicLink() ? "symlink" : entry.isFile() ? "file" : "other");
    } catch {
      entries.set(name, "other");
    }
  }
  return { path, entries };
}

export type ReadResult =
  | { ok: true; sha256: string; bytes: number; data: Buffer | null }
  | { ok: false; reason: string };

/** Never read a name that is not a bare one, whatever called for it. */
const BARE_NAME = /^[^/\\\0]+$/;

/**
 * Reads the file `name` of `listing` once, hashing as it goes, and gives it back whole when `keep`.
 * Refuses a link, anything that is not a regular file, and a file over `limit` bytes.
 */
export async function readBundleFile(
  listing: DirectoryListing,
  name: string,
  limit: number,
  keep: boolean,
): Promise<ReadResult> {
  if (!BARE_NAME.test(name) || name === "." || name === "..") {
    return { ok: false, reason: "not a bare file name" };
  }
  if (listing.entries.get(name) !== "file") return { ok: false, reason: "not a regular file" };
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(
      join(listing.path, name),
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    if (!(await handle.stat()).isFile()) return { ok: false, reason: "not a regular file" };
    const hash = createHash("sha256");
    const chunks: Buffer[] = [];
    const chunk = Buffer.allocUnsafe(64 * 1024);
    let total = 0;
    for (;;) {
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > limit) return { ok: false, reason: `over ${limit} bytes` };
      const part = chunk.subarray(0, bytesRead);
      hash.update(part);
      if (keep) chunks.push(Buffer.from(part));
    }
    return { ok: true, sha256: hash.digest("hex"), bytes: total, data: keep ? Buffer.concat(chunks) : null };
  } catch (error) {
    return { ok: false, reason: `unreadable (${errorCode(error)})` };
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

function errorCode(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : "error";
}
