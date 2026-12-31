const messages = {
  unauthenticated: "Bạn chưa đăng nhập.",
  invalid_token: "Phiên đăng nhập không hợp lệ hoặc đã hết hạn.",
  oauth_cancelled: "Bạn đã hủy đăng nhập GitHub.",
  token_failed: "Không xác thực được với GitHub, hãy thử lại."
};
const reason = new URLSearchParams(location.search).get("reason");
if (Object.hasOwn(messages, reason)) {
  const box = document.getElementById("msg");
  box.textContent = messages[reason];
  box.hidden = false;
}
