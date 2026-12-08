import { DatabaseSync } from 'node:sqlite';
import { insist } from './contract.js';

export function transaction(db, operation, readOnly = false) {
  db.exec(readOnly ? 'BEGIN' : 'BEGIN IMMEDIATE');
  try {
    const value = operation();
    db.exec('COMMIT');
    return value;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export function openStore(path, version, schema) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    transaction(db, () => {
      const { user_version: found } = db.prepare('PRAGMA user_version').get();
      insist(found === version || found === 0, 'database', '不能混用两种数据库角色或不同版本');
      if (found === 0) {
        const { n } = db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        insist(n === 0, 'database', '拒绝覆盖已有数据库结构');
        db.exec(schema);
        db.exec('PRAGMA user_version=' + version);
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}
