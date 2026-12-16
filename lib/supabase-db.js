const endpoint = 'https://ebasjzitjxsccpprcdxj.supabase.co/functions/v1/sql-bridge';

export const db = {
  async query(statement, params = []) {
    const secretKey = process.env.SUPABASE_SECRET_KEY;
    if (!secretKey) throw new Error('Supabase server connection is not configured');
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'apikey': secretKey },
      body: JSON.stringify({ sql: statement, params })
    });
    let result = {};
    try { result = await response.json(); } catch (_) {}
    if (!response.ok) throw new Error(result.error || 'Supabase database request failed');
    return { rows: Array.isArray(result.rows) ? result.rows : [], rowCount: Number(result.rowCount || 0) };
  }
};
