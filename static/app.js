// Формы с data-method="PUT" / "DELETE" отправляются через fetch.
// CSRF-токен берётся из <meta name="csrf-token"> и кладётся в заголовок X-CSRF-Token (C2).
document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!form.dataset.method) return; // обычные формы уходят сами, со скрытым полем csrf_token
  event.preventDefault();
  const response = await fetch(form.dataset.action, {
    method: form.dataset.method,
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content,
    },
    body: JSON.stringify(Object.fromEntries(new FormData(form))),
  });
  if (response.ok) location.reload();
  else alert("Ошибка " + response.status);
});
