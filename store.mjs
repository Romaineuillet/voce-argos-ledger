// Private storage adapter only. Never accept unverified requests from a webhook.
export function decide(storage, req, now=Date.now()) {
  const sql=storage.sql;
  return storage.transactionSync(()=>{
    const [t]=sql.exec('SELECT * FROM authority WHERE id=1').toArray();
    if(sql.exec("SELECT fingerprint FROM retired WHERE fingerprint=?",req.fingerprint).toArray().length)return false;
    if(!t || t.enabled!==1 || t.checked>now || t.until_ms<=now ||
       t.until_ms-t.checked>300000 || t.fingerprint!==req.fingerprint ||
       t.ledger!==req.ledger || t.epoch!==req.epoch ||
       t.release_digest!==req.releaseDigest || !Number.isSafeInteger(req.expires) ||
       !Number.isSafeInteger(req.issued) || req.issued>now || req.expires<=now ||
       req.expires-req.issued>86400000 ||
       typeof req.nonce!=='string' || !/^[0-9a-f]{32,64}$/.test(req.nonce)) return false;
    if(sql.exec('SELECT nonce FROM revoked WHERE nonce=? UNION SELECT nonce FROM used WHERE nonce=?',req.nonce,req.nonce).toArray().length) return false;
    if(req.operation==='verify')return true;
    if(req.operation!=='consume')return false;
    sql.exec('INSERT INTO used(nonce,release_digest,used_ms) VALUES(?,?,?)',req.nonce,req.releaseDigest,now);
    return true;
  });
}
export function schema(sql) {
  sql.exec("CREATE TABLE IF NOT EXISTS watermark(id INTEGER PRIMARY KEY,epoch INTEGER NOT NULL,stamp TEXT NOT NULL)");
  sql.exec("CREATE TABLE IF NOT EXISTS retired(fingerprint TEXT PRIMARY KEY)");
  sql.exec('CREATE TABLE IF NOT EXISTS authority(id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL,checked INTEGER NOT NULL,until_ms INTEGER NOT NULL,epoch INTEGER NOT NULL,fingerprint TEXT NOT NULL,ledger TEXT NOT NULL,release_digest TEXT NOT NULL)');
  sql.exec('CREATE TABLE IF NOT EXISTS revoked(nonce TEXT PRIMARY KEY)');
  sql.exec('CREATE TABLE IF NOT EXISTS used(nonce TEXT PRIMARY KEY,release_digest TEXT NOT NULL,used_ms INTEGER NOT NULL)');
}

