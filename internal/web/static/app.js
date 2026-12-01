// Minimal progressive enhancement. Everything works without JavaScript;
// these handlers only add convenience (select all, confirm, double-submit).
document.addEventListener("change", (e) => {
  const t = e.target;
  if (t instanceof HTMLInputElement && t.classList.contains("checkall")) {
    const table = t.closest("table");
    if (!table) return;
    table.querySelectorAll('input[name="site_id"], input[name="pick"]').forEach((cb) => {
      cb.checked = t.checked;
    });
  }
});

document.addEventListener("submit", (e) => {
  const form = e.target;
  if (!(form instanceof HTMLFormElement)) return;
  const submitter = e.submitter;
  const action = (submitter && submitter.formAction) || form.action || "";

  if (action.endsWith("/sites/delete")) {
    const n = form.querySelectorAll('input[name="site_id"]:checked').length;
    if (n === 0) {
      e.preventDefault();
      window.alert("削除するサイトを選択してください。");
      return;
    }
    if (!window.confirm(`${n} 件のサイトと診断履歴を削除します。元に戻せません。`)) {
      e.preventDefault();
      return;
    }
  }

  // Prevent accidental double submissions on slow collection runs.
  window.setTimeout(() => {
    form.querySelectorAll('button[type="submit"]').forEach((b) => {
      b.disabled = true;
    });
  }, 30);
});
