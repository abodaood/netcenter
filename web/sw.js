// مركز الشبكة — يجعل البرنامج قابلاً للتثبيت كتطبيق مستقل. لا يخزّن بيانات الشبكة.
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.mode==='navigate'){e.respondWith(fetch(e.request).catch(()=>new Response('<meta charset=utf-8><body style="font:18px system-ui;padding:40px;direction:rtl">مركز الشبكة غير متاح الآن — تأكد أن الكمبيوتر الذي يشغّله يعمل وأنك على نفس الشبكة.</body>',{headers:{'Content-Type':'text/html; charset=utf-8'}})))}});
