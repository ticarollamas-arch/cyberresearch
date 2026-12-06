// Exemplo de bundle client-side para teste do `hofhunt js-surface`

// 1. Listener seguro (será descartado como falso positivo pelo hofhunt):
window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.exemplo.com") {
    return;
  }
  console.log("Mensagem confiável:", event.data);
});

// 2. Listener com validação frágil de origin + vazamento wildcard:
window.addEventListener("message", function (ev) {
  if (ev.origin.indexOf("exemplo.com") !== -1) {
    window.parent.postMessage({ oauth_token: window.__SESSION_TOKEN__ }, "*");
  }
});

// 3. Catálogo GraphQL e Google RPC extraído passivamente:
const GQL_CALL = { operationName: "ViewerWorkspaceRoleQuery", doc_id: "884422110099" };
const RPC_ENDPOINT = "/_/WorkspaceUi/data/batchexecute?rpcids=r9K2Lm";
