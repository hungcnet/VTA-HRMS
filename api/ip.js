// Vercel Serverless Function: GET /api/ip
// Trả về IP công cộng của người gọi kèm chữ ký HMAC (hết hạn sau 60 giây).
// Apps Script dùng cùng khoá NET_SECRET để kiểm tra chữ ký, nên nhân viên không tự bịa IP được.
const crypto = require("crypto");

module.exports = function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const secret = process.env.NET_SECRET;
  if (!secret) {
    res.status(500).json({ ok: false, error: "Chưa đặt biến môi trường NET_SECRET trên Vercel." });
    return;
  }
  const xff = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  let ip = xff || String(req.headers["x-real-ip"] || "").trim() || (req.socket && req.socket.remoteAddress) || "";
  ip = ip.replace(/^\[|\]$/g, "").replace(/^::ffff:/i, "");
  if (!ip) {
    res.status(500).json({ ok: false, error: "Không đọc được IP của người gọi." });
    return;
  }
  const exp = Date.now() + 60 * 1000;
  const sig = crypto.createHmac("sha256", secret).update(ip + "|" + exp).digest("hex");
  res.status(200).json({ ok: true, ip, exp, proof: ip + "|" + exp + "|" + sig });
};
