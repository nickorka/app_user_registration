import fs from 'node:fs';
import snowflake from 'snowflake-sdk';

snowflake.configure({ logLevel: 'WARN' });

const opts = {
  account: process.env.SNOWFLAKE_ACCOUNT,
  username: process.env.SNOWFLAKE_USER,
  role: process.env.SNOWFLAKE_ROLE,
  warehouse: process.env.SNOWFLAKE_WAREHOUSE,
  database: 'APPS',
  schema: 'USERS',
  clientSessionKeepAlive: true,
};
if (process.env.SNOWFLAKE_PRIVATE_KEY_PATH) {
  opts.authenticator = 'SNOWFLAKE_JWT';
  opts.privateKey = fs.readFileSync(process.env.SNOWFLAKE_PRIVATE_KEY_PATH, 'utf8');
} else {
  opts.password = process.env.SNOWFLAKE_PASSWORD;
}

const pool = snowflake.createPool(opts, { max: 5, min: 0 });

// Runs a statement with bind variables (never string-concatenate user input).
export function query(sqlText, binds = []) {
  return pool.use(
    (conn) =>
      new Promise((resolve, reject) => {
        conn.execute({
          sqlText,
          binds,
          complete: (err, _stmt, rows) => (err ? reject(err) : resolve(rows ?? [])),
        });
      })
  );
}

export async function one(sqlText, binds) {
  const rows = await query(sqlText, binds);
  return rows[0] ?? null;
}
