/**
 * SCMS WebAuthn (FIDO2 / Passkeys) Client Helper
 * Supports Fingerprint, Face ID, Windows Hello, Touch ID, and Hardware Security Keys.
 * Raw biometric data never leaves the authenticator device.
 */
const SCMSWebAuthn = {
    isSupported() {
        return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create && navigator.credentials.get);
    },

    base64UrlToBuffer(base64url) {
        const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
        const base64 = (base64url + padding).replace(/-/g, '+').replace(/_/g, '/');
        const raw = window.atob(base64);
        const buffer = new ArrayBuffer(raw.length);
        const view = new Uint8Array(buffer);
        for (let i = 0; i < raw.length; i++) {
            view[i] = raw.charCodeAt(i);
        }
        return buffer;
    },

    bufferToBase64Url(buffer) {
        const bytes = new Uint8Array(buffer);
        let str = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            str += String.fromCharCode(bytes[i]);
        }
        return window.btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    },

    async registerPasskey(apiEndpoint, csrfToken, deviceName) {
        if (!this.isSupported()) {
            throw new Error('WebAuthn / Passkeys are not supported in this browser or context (requires localhost or HTTPS).');
        }

        const optRes = await fetch(apiEndpoint + '?action=register_options', {
            method: 'GET',
            credentials: 'same-origin',
        });
        const optData = await optRes.json();
        if (!optData.ok) {
            throw new Error(optData.error || 'Could not start passkey registration.');
        }

        const pk = optData.publicKey;
        pk.challenge = this.base64UrlToBuffer(pk.challenge);
        pk.user.id = this.base64UrlToBuffer(pk.user.id);
        if (Array.isArray(pk.excludeCredentials)) {
            pk.excludeCredentials = pk.excludeCredentials.map((c) => ({
                ...c,
                id: this.base64UrlToBuffer(c.id),
            }));
        }

        const credential = await navigator.credentials.create({ publicKey: pk });
        if (!credential) {
            throw new Error('Passkey creation was cancelled.');
        }

        const transports = typeof credential.response.getTransports === 'function'
            ? credential.response.getTransports()
            : [];

        const verifyRes = await fetch(apiEndpoint, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfToken,
            },
            body: JSON.stringify({
                action: 'register_verify',
                device_name: deviceName || 'Biometric Passkey',
                id: credential.id,
                rawId: this.bufferToBase64Url(credential.rawId),
                transports,
                clientDataJSON: this.bufferToBase64Url(credential.response.clientDataJSON),
                attestationObject: this.bufferToBase64Url(credential.response.attestationObject),
            }),
        });

        const verifyData = await verifyRes.json();
        if (!verifyData.ok) {
            throw new Error(verifyData.error || 'Passkey verification failed on the server.');
        }
        return verifyData;
    },

    async authenticateWithPasskey(apiEndpoint, csrfToken, email = '') {
        if (!this.isSupported()) {
            throw new Error('Biometric Passkeys (WebAuthn) require a modern browser on HTTPS or localhost.');
        }

        const query = new URLSearchParams({ action: 'auth_options' });
        if (email.trim() !== '') {
            query.set('email', email.trim());
        }

        const optRes = await fetch(apiEndpoint + '?' + query.toString(), {
            method: 'GET',
            credentials: 'same-origin',
        });
        const optData = await optRes.json();
        if (!optData.ok) {
            throw new Error(optData.error || 'Unable to initialize passkey login.');
        }

        const pk = optData.publicKey;
        pk.challenge = this.base64UrlToBuffer(pk.challenge);
        if (Array.isArray(pk.allowCredentials)) {
            pk.allowCredentials = pk.allowCredentials.map((c) => ({
                ...c,
                id: this.base64UrlToBuffer(c.id),
            }));
        }

        const assertion = await navigator.credentials.get({ publicKey: pk });
        if (!assertion) {
            throw new Error('Biometric prompt was cancelled.');
        }

        const verifyRes = await fetch(apiEndpoint, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfToken,
            },
            body: JSON.stringify({
                action: 'auth_verify',
                id: assertion.id,
                rawId: this.bufferToBase64Url(assertion.rawId),
                clientDataJSON: this.bufferToBase64Url(assertion.response.clientDataJSON),
                authenticatorData: this.bufferToBase64Url(assertion.response.authenticatorData),
                signature: this.bufferToBase64Url(assertion.response.signature),
                userHandle: assertion.response.userHandle ? this.bufferToBase64Url(assertion.response.userHandle) : null,
            }),
        });

        const verifyData = await verifyRes.json();
        if (!verifyData.ok) {
            throw new Error(verifyData.error || 'Passkey authentication failed.');
        }
        return verifyData;
    }
};
