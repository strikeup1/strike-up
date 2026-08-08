import { promises as fs } from "node:fs";
import path from "node:path";
import { DEFAULT_CONTENT, DEFAULT_LINKS } from "./defaults.js";
import { hashPassword, randomToken } from "./crypto.js";

const DATA_DIR =
  process.env.STRIKEUP_DATA_DIR ||
  (process.env.VERCEL ? "/tmp/data" : path.join(import.meta.dirname, "..", "data"));

function deepMerge(base, override) {
  if (override === undefined || override === null) return base;
  if (typeof base !== "object" || typeof override !== "object") return override;
  if (Array.isArray(base) || Array.isArray(override)) {
    return Array.isArray(override) ? override : base;
  }
  const out = { ...base };
  for (const key of Object.keys(override)) {
    out[key] = deepMerge(base[key], override[key]);
  }
  return out;
}

async function readJson(file) {
  try {
    const raw = await fs.readFile(file, "utf8");
    return JSON.parse(raw);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    console.error(`[store] failed to read ${file}:`, err.message);
    return null;
  }
}

async function writeJson(file, data) {
  await fs.mkdir(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(data, null, 2), "utf8");
  await fs.rename(tmp, file);
}

export class Store {
  async content() {
    const stored = await readJson(this.#file("content.json"));
    return stored ? deepMerge(DEFAULT_CONTENT, stored) : structuredClone(DEFAULT_CONTENT);
  }

  async saveContent(content) {
    await writeJson(this.#file("content.json"), content);
  }

  async links() {
    const stored = await readJson(this.#file("links.json"));
    return stored && Array.isArray(stored) ? stored : structuredClone(DEFAULT_LINKS);
  }

  async saveLinks(links) {
    await writeJson(this.#file("links.json"), links);
  }

  async users() {
    const stored = await readJson(this.#file("users.json"));
    return stored && Array.isArray(stored) ? stored : [];
  }

  async saveUsers(users) {
    await writeJson(this.#file("users.json"), users);
  }

  async ensureSeed() {
    const users = await this.users();
    if (users.length === 0) {
      const username = (process.env.STRIKEUP_ADMIN_USER || "owner").toLowerCase();
      const password = process.env.STRIKEUP_ADMIN_PASSWORD || "StrikeUp@2026";
      const { salt, hash } = hashPassword(password);
      const now = new Date().toISOString();
      await this.saveUsers([
        {
          id: randomToken(8),
          username,
          role: "owner",
          active: true,
          salt,
          passwordHash: hash,
          createdAt: now,
          lastLogin: null
        }
      ]);
      if (!process.env.STRIKEUP_ADMIN_PASSWORD) {
        console.warn(
          `[seed] Created default owner account — username: "${username}", password: "${password}". ` +
            "Change it in the admin panel (Settings) and set STRIKEUP_ADMIN_PASSWORD for production."
        );
      } else {
        console.log(`[seed] Created owner account "${username}" from environment.`);
      }
    }
  }

  #file(name) {
    return path.join(DATA_DIR, name);
  }
}
