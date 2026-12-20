/* Decrypts the archived site (AES-256-GCM, key derived from the access key with PBKDF2-SHA256).
   The access key itself is never stored in the site; a wrong key simply fails to decrypt. */
function oldSiteDecrypt(pass, url){
  function b64(s){var r=atob(s),a=new Uint8Array(r.length);for(var i=0;i<r.length;i++)a[i]=r.charCodeAt(i);return a;}
  return fetch(url,{cache:'no-store'}).then(function(r){return r.json();}).then(function(d){
    var enc=new TextEncoder();
    return crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']).then(function(base){
      return crypto.subtle.deriveKey({name:'PBKDF2',salt:b64(d.salt),iterations:d.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    }).then(function(k){
      return crypto.subtle.decrypt({name:'AES-GCM',iv:b64(d.iv)},k,b64(d.ct));
    }).then(function(buf){return new TextDecoder().decode(buf);});
  });
}

/* Same scheme, for binary payloads (the resume PDF, locked with its own access key). */
function resumeDecrypt(pass, url){
  function b64(s){var r=atob(s),a=new Uint8Array(r.length);for(var i=0;i<r.length;i++)a[i]=r.charCodeAt(i);return a;}
  return fetch(url,{cache:'no-store'}).then(function(r){return r.json();}).then(function(d){
    return crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']).then(function(base){
      return crypto.subtle.deriveKey({name:'PBKDF2',salt:b64(d.salt),iterations:d.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
    }).then(function(k){return crypto.subtle.decrypt({name:'AES-GCM',iv:b64(d.iv)},k,b64(d.ct));});
  });
}
