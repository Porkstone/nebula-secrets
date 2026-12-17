self.addEventListener("push", (event) => {
  event.waitUntil(
    self.registration.showNotification("Nebula Secrets", {
      body: "An agent is requesting access. Open the vault to review.",
      icon: "/favicon-192.png",
      tag: "agent-access",
    }),
  );
});
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(self.clients.openWindow("/#agents"));
});
