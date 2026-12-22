/**
 * Drops the developer packages from `npm-shrinkwrap.json`, for the tarball only.
 *
 * npm installs every entry of a dependency's shrinkwrap, those marked `dev` and those for other
 * platforms included, so publishing the repository's own file gave each user 1.9 GB of compilers
 * and linters. Run it on a checkout that is about to be packed; never commit its result, because
 * `npm ci` in the repository needs the developer entries.
 *
 * Dependency-free: node built-ins only (the publish job installs nothing).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const file = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "npm-shrinkwrap.json");
const lock = JSON.parse(readFileSync(file, "utf8"));
const entries = Object.entries(lock.packages);
const kept = entries.filter(([, entry]) => entry.dev !== true);
lock.packages = Object.fromEntries(kept);
delete lock.packages[""].devDependencies;

// A production package that lost a dependency would install something unpinned in its place.
for (const [path, entry] of kept) {
  for (const name of Object.keys(entry.dependencies ?? {})) {
    let at = path;
    while (!lock.packages[at === "" ? `node_modules/${name}` : `${at}/node_modules/${name}`]) {
      if (at === "") throw new Error(`${path || "the package"} needs ${name}, which is not in the pruned shrinkwrap`);
      at = at.slice(0, Math.max(0, at.lastIndexOf("/node_modules/")));
    }
  }
}

writeFileSync(file, `${JSON.stringify(lock, null, 2)}\n`);
console.log(`npm-shrinkwrap.json: ${kept.length - 1} packages kept, ${entries.length - kept.length} developer packages dropped`);
