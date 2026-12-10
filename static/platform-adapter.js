(function () {
  'use strict';

  let csrf = '';
  let sessionPromise;
  let snapshotPromise;
  const listeners = new Map();
  const fingerprints = new Map();
  let polling = false;

  function errorFrom(response, body) {
    const error = new Error(body && body.error ? body.error : 'Request failed.');
    error.code = response.status === 403 ? 'revoked'
      : response.status === 413 ? 'quota_exceeded'
        : response.status === 404 ? 'invalid_argument'
          : response.status === 400 || response.status === 409 ? 'invalid_argument'
            : 'unavailable';
    error.status = response.status;
    return error;
  }

  async function request(url, options) {
    options = options || {};
    const headers = Object.assign({}, options.headers || {});
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
    if (options.method && options.method !== 'GET' && csrf) headers['X-CSRF-Token'] = csrf;
    const response = await fetch(url, Object.assign({ credentials: 'same-origin' }, options, { headers: headers }));
    let body;
    try { body = await response.json(); } catch (_) { body = {}; }
    if (!response.ok) throw errorFrom(response, body);
    return body;
  }

  async function loadSession() {
    if (!sessionPromise) {
      sessionPromise = request('/api/session').then(function (value) {
        csrf = value.csrf || '';
        return value.user;
      }).catch(function (error) {
        sessionPromise = null;
        throw error;
      });
    }
    return sessionPromise;
  }

  function notify(snapshot) {
    const collections = snapshot && snapshot.collections || {};
    listeners.forEach(function (callbacks, name) {
      const docs = (collections[name] || []).map(function (row) {
        return { id: row.id, exists: true, data: function () { return row.data; }, metadata: {} };
      });
      const fingerprint = JSON.stringify(collections[name] || []);
      if (fingerprints.get(name) === fingerprint) return;
      fingerprints.set(name, fingerprint);
      const value = { docs: docs, size: docs.length, empty: docs.length === 0, docChanges: function () { return []; }, metadata: {} };
      callbacks.slice().forEach(function (callback) { callback.next(value); });
    });
  }

  function refresh() {
    if (snapshotPromise) return snapshotPromise;
    snapshotPromise = request('/api/snapshot').then(function (value) {
      notify(value);
    }).catch(function (error) {
      if (error.status === 401) window.location.assign('/login');
      listeners.forEach(function (callbacks) {
        callbacks.forEach(function (pair) {
          if (pair.error) pair.error(error);
        });
      });
    }).finally(function () {
      snapshotPromise = null;
    });
    return snapshotPromise;
  }

  function db() {
    return {
      collection: function (collection) {
        return {
          onSnapshot: function (next, failed) {
            const callback = { next: next, error: failed };
            const entries = listeners.get(collection) || [];
            entries.push(callback);
            listeners.set(collection, entries);
            if (!polling) {
              polling = true;
              window.setInterval(refresh, 5000);
            }
            if (!snapshotPromise) {
              snapshotPromise = request('/api/snapshot').then(function (value) {
                notify(value);
              }).catch(function (error) {
                if (error.status === 401) window.location.assign('/login');
                listeners.forEach(function (callbacks) {
                  callbacks.forEach(function (pair) { if (pair.error) pair.error(error); });
                });
              }).finally(function () {
                snapshotPromise = null;
              });
            }
            return function () {
              const current = listeners.get(collection) || [];
              listeners.set(collection, current.filter(function (item) { return item !== callback; }));
            };
          },
          doc: function (id) {
            const url = '/api/data/' + encodeURIComponent(collection) + '/' + encodeURIComponent(id);
            return {
              set: function (data) { return request(url, { method: 'POST', body: JSON.stringify(data) }).then(refresh); },
              update: function (data) { return request(url, { method: 'PATCH', body: JSON.stringify(data) }).then(refresh); },
              delete: function () { return request(url, { method: 'DELETE' }).then(refresh); }
            };
          }
        };
      }
    };
  }

  const user = {
    canEdit: async function () {
      const current = await loadSession();
      return !!current.isAdmin;
    },
    isOwner: async function () { return false; },
    can: async function () { return true; },
    me: async function () {
      const current = await loadSession();
      return { id: current.id, name: current.name, email: current.email };
    },
    search: async function (query) {
      const result = await request('/api/users/search?q=' + encodeURIComponent(query || ''));
      return result.users || [];
    },
    createAccount: async function (data) {
      const result = await request('/api/users', { method: 'POST', body: JSON.stringify(data) });
      sessionPromise = null;
      await refresh();
      return result;
    },
    updateAccount: async function (id, data) {
      const result = await request('/api/users/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify(data) });
      sessionPromise = null;
      await refresh();
      return result;
    }
  };

  const assets = {
    upload: async function (blob, options) {
      options = options || {};
      await loadSession();
      const response = await fetch('/api/assets', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': options.type || blob.type || 'application/octet-stream',
          'X-CSRF-Token': csrf,
          'X-File-Collection': options.coll || '',
          'X-File-Record': options.rid || '',
          'X-File-Name': encodeURIComponent(options.name || 'attachment')
        },
        body: blob
      });
      let result;
      try { result = await response.json(); } catch (_) { result = {}; }
      if (!response.ok) throw errorFrom(response, result);
      return result;
    },
    list: async function () {
      return request('/api/assets');
    }
  };

  window.claude = {
    use: async function (service) {
      if (service === 'db') return db();
      if (service === 'user') return user;
      if (service === 'assets') return assets;
      throw new Error('Unsupported platform service: ' + service);
    }
  };
  window.__ntLogout = async function () {
    await request('/api/logout', { method: 'POST', body: '{}' });
    sessionPromise = null;
    window.location.assign('/login');
  };
})();
