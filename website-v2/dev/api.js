'use strict';
devShell('api.html');
veyEndpoint().then(e => { document.getElementById('base').textContent = e; }).catch(e => { document.getElementById('base').textContent = e.message; });
