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
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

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

/** Is `path` the directory `root` or something under it? Both absolute and resolved. */
function isWithin(root: string, path: string): boolean {
  const rel = relative(root, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** Is `path` the top of a file system (`/`, `C:\`)? Resolved and absolute. */
function isFilesystemRoot(path: string): boolean {
  return dirname(path) === path;
}

const FILESYSTEM_ROOT =
  "The filesystem root is not a usable bundle directory or bundle root. Set ARKWARDEN_MCP_BUNDLE_ROOT to the folder that holds the bundles.";

const LINK_ON_THE_WAY =
  "The directory is, or is reached through, a symbolic link; name the real directory.";

const OUTSIDE_ROOT =
  "The directory is outside the folder this server may read bundles from. Set ARKWARDEN_MCP_BUNDLE_ROOT to the folder that holds them.";

/**
 * Refuses `path` at the first symbolic link below `root`, before anything beyond that link is asked
 * about: an answer from past a link would say what exists outside the root.
 */
async function refuseLinkBelow(root: string, path: string): Promise<void> {
  let step = root;
  for (const part of relative(root, path).split(sep).filter(Boolean)) {
    step = join(step, part);
    let stat: Awaited<ReturnType<typeof lstat>>;
    try {
      stat = await lstat(step);
    } catch (error) {
      throw new BundleDirectoryError(`The directory could not be read: ${errorCode(error)}.`);
    }
    if (stat.isSymbolicLink()) throw new BundleDirectoryError(LINK_ON_THE_WAY);
  }
}

/**
 * Lists `directory`. Refuses a path that holds a NUL or a `..` segment, a network-share or device
 * path (`\\host\share`, `\\?\`, `\\.\`), one that does not exist or is not a directory, and one
 * that is itself a symbolic link or, below the `root`, is reached through one. The filesystem root is refused as the `root` (or as the directory when
 * there is none), since it would allow every directory. With a `root`, the directory must be that folder or inside it, both
 * as written and once every link on the way is resolved; a path outside it is refused before the file
 * system is asked about it, so the answer says nothing about what is there.
 */
export async function listBundleDirectory(directory: string, root?: string): Promise<DirectoryListing> {
  if (directory.length === 0 || directory.includes("\0")) {
    throw new BundleDirectoryError("The directory path is empty or holds a NUL character.");
  }
  if (directory.split(/[\\/]+/).includes("..")) {
    throw new BundleDirectoryError("The directory path may not contain a '..' segment.");
  }
  // A network share (UNC) or a device path would make the OS reach out, or open a device, to answer.
  if (/^[\\/]{2}/.test(directory)) {
    throw new BundleDirectoryError("The directory path may not be a network share or device path.");
  }
  const path = resolve(directory);
  const rootPath = root === undefined ? undefined : resolve(root);
  // A bundle root of `/` (a server started there) would allow every directory on the machine.
  if (isFilesystemRoot(rootPath ?? path)) throw new BundleDirectoryError(FILESYSTEM_ROOT);
  if (rootPath !== undefined && !isWithin(rootPath, path)) throw new BundleDirectoryError(OUTSIDE_ROOT);
  if (rootPath !== undefined) await refuseLinkBelow(rootPath, path);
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
  if (rootPath !== undefined) {
    // A second check, on the resolved paths, of what the walk above already refuses.
    let realPath: string;
    let realRoot: string;
    try {
      [realPath, realRoot] = await Promise.all([realpath(path), realpath(rootPath)]);
    } catch (error) {
      throw new BundleDirectoryError(`The directory could not be read: ${errorCode(error)}.`);
    }
    if (isFilesystemRoot(realRoot)) throw new BundleDirectoryError(FILESYSTEM_ROOT);
    if (!isWithin(realRoot, realPath)) throw new BundleDirectoryError(OUTSIDE_ROOT);
  }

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
