import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

function walk(directory) {
  for (const entry of readdirSync(directory,{ withFileTypes:true })) {
    const path = join(directory,entry.name);
    if (entry.isDirectory()) walk(path);
    if (entry.isFile() && path.endsWith('.js')) {
      const checked = spawnSync(process.execPath,['--check',path],{stdio:'inherit'});
      if (checked.error) throw checked.error;
      if (checked.status !== 0) process.exit(checked.status ?? 1);
    }
  }
}

for (const directory of ['fieldnet','test','tools']) walk(directory);
