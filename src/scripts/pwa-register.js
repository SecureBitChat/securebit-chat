// PWA Service Worker Registration
if ('serviceWorker' in navigator) {
  window.addEventListener('load', async () => {
    try {
      // Root-absolute, both of them. Every locale is its own page in its own
      // subdirectory, so './sw.js' asks /ar/ for /ar/sw.js — a 404, and no Service
      // Worker at all on twelve of the thirteen pages. There is one worker for the
      // whole site and it needs the whole site as its scope, or an installed app
      // that started at /ar/ would stop being offline-capable the moment it
      // navigated to the root.
      const registration = await navigator.serviceWorker.register('/sw.js', {
        scope: '/',
        updateViaCache: 'none',
      });

      // Store registration for use in other modules
      window.swRegistration = registration;

      // Listen for updates
      registration.addEventListener('updatefound', () => {
        const newWorker = registration.installing;

        newWorker.addEventListener('statechange', () => {
          if (newWorker.state === 'installed' && navigator.serviceWorker.controller) {

            const isPWAInstalled =
              window.matchMedia('(display-mode: standalone)').matches ||
              window.navigator.standalone === true ||
              (window.pwaInstallPrompt && window.pwaInstallPrompt.isInstalled);

            if (isPWAInstalled) {
              // If this is PWA, show update notification
              if (typeof window.showUpdateNotification === 'function') {
                window.showUpdateNotification();
              }
            } else {
              // If this is browser, show install prompt
              if (window.pwaInstallPrompt && !window.pwaInstallPrompt.isInstalled) {
                setTimeout(() => {
                  window.pwaInstallPrompt.showInstallOptions();
                }, 2000);
              }
            }
          }
        });
      });
    } catch (error) {
      console.error('❌ PWA: Service Worker registration failed:', error);
      if (window.DEBUG_MODE) {
        setTimeout(() => {
          if (typeof window.showServiceWorkerError === 'function') {
            window.showServiceWorkerError(error);
          }
        }, 2000);
      }
    }
  });
}

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.ready.then((registration) => {

    const isPWAInstalled =
      window.matchMedia('(display-mode: standalone)').matches ||
      window.navigator.standalone === true;


    if (window.pwaInstallPrompt && window.pwaInstallPrompt.setServiceWorkerRegistration) {
      window.pwaInstallPrompt.setServiceWorkerRegistration(registration);
      if (isPWAInstalled && !window.pwaInstallPrompt.isInstalled) {
        console.log('✅ PWA already installed, updating status');
        window.pwaInstallPrompt.isInstalled = true;
        window.pwaInstallPrompt.hideInstallPrompts();
      }
    }

    if (window.pwaOfflineManager && window.pwaOfflineManager.setServiceWorkerRegistration) {
      window.pwaOfflineManager.setServiceWorkerRegistration(registration);
    }
  });

  // Listen to Service Worker messages
  navigator.serviceWorker.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'SW_ACTIVATED') {

      const isPWAInstalled =
        window.matchMedia('(display-mode: standalone)').matches ||
        window.navigator.standalone === true ||
        (window.pwaInstallPrompt && window.pwaInstallPrompt.isInstalled);

      if (isPWAInstalled) {
        setTimeout(() => {
          if (typeof window.showUpdateNotification === 'function') {
            window.showUpdateNotification();
          }
        }, 1000);
      } else {
        if (window.pwaInstallPrompt && !window.pwaInstallPrompt.isInstalled) {
          setTimeout(() => {
            window.pwaInstallPrompt.showInstallOptions();
          }, 2000);
        }
      }
    }
  });
}
