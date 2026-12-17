import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { resolve, sep } from 'node:path';

/**
 * Validates and resolves a filesystem path supplied to local QA scripts.
 * Rejects empty strings and embedded NUL bytes; when a baseDir is provided,
 * enforces that the resolved path stays inside baseDir.
 */
export function resolveSafePath(target, baseDir) {
  if (typeof target !== 'string' || target.length === 0 || target.includes('\0')) {
    throw new Error('Invalid filesystem path');
  }
  const abs = resolve(target);
  if (baseDir !== undefined) {
    const base = resolve(baseDir);
    if (abs !== base && !abs.startsWith(base + sep)) {
      throw new Error(`Path escapes allowed base directory: ${target}`);
    }
  }
  return abs;
}

export async function safeMkdir(dirPath, baseDir) {
  const abs = resolveSafePath(dirPath, baseDir);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- validated via resolveSafePath
  await mkdir(abs, { recursive: true });
  return abs;
}

export async function safeReadFile(filePath, encoding, baseDir) {
  const abs = resolveSafePath(filePath, baseDir);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- validated via resolveSafePath
  return encoding === undefined ? readFile(abs) : readFile(abs, encoding);
}

export async function safeWriteFile(filePath, content, baseDir) {
  const abs = resolveSafePath(filePath, baseDir);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- validated via resolveSafePath
  await writeFile(abs, content);
}

export async function safeReaddir(dirPath, baseDir) {
  const abs = resolveSafePath(dirPath, baseDir);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- validated via resolveSafePath
  return readdir(abs);
}
