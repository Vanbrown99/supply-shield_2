import type { UploadFile } from "./types";

// Same directories the backend skips: installed packages and build outputs, never sources of truth.
const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "__pycache__", "target", "dist", "build",
  "vendor", "site-packages", ".tox", ".gradle", "obj", ".next", ".nuxt", "coverage", ".mypy_cache", ".idea"]);
export const MAX_FILES = 2000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;

export interface PickedFile {
  file: File;
  path: string;
}

export function keep(path: string, size: number): boolean {
  const dirs = path.split("/").slice(0, -1);
  return size <= MAX_FILE_BYTES && !dirs.some((d) => SKIP_DIRS.has(d));
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

/** Text files are sent as UTF-8; archives and anything that is not valid UTF-8 as base64. */
export async function readUpload({ file, path }: PickedFile): Promise<UploadFile> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    const content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { name: path, content, encoding: "utf-8", size: file.size };
  } catch {
    return { name: path, content: toBase64(bytes), encoding: "base64", size: file.size };
  }
}

export function fromInput(list: FileList | null): PickedFile[] {
  return Array.from(list ?? []).map((file) => ({ file, path: file.webkitRelativePath || file.name }));
}

async function walk(entry: FileSystemEntry, out: PickedFile[]): Promise<void> {
  if (entry.isFile) {
    const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
    out.push({ file, path: entry.fullPath.replace(/^\//, "") });
    return;
  }
  if (SKIP_DIRS.has(entry.name)) return;
  const reader = (entry as FileSystemDirectoryEntry).createReader();
  // readEntries returns results in batches: call it until it yields nothing.
  for (;;) {
    const batch = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
    if (!batch.length) break;
    for (const child of batch) await walk(child, out);
  }
}

/** Files and whole folders dropped on the page. */
export async function fromDrop(dt: DataTransfer | null): Promise<PickedFile[]> {
  if (!dt) return [];
  const entries = Array.from(dt.items ?? []).map((i) => i.webkitGetAsEntry?.()).filter(Boolean) as FileSystemEntry[];
  if (!entries.length) return fromInput(dt.files);
  const out: PickedFile[] = [];
  for (const e of entries) await walk(e, out);
  return out;
}
