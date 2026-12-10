function setupWizard() {
    return {
        step: 1,
        adminExists: false,
        jwtToken: '',
        newPassword: '',
        confirmPassword: '',
        loginPassword: '',
        authError: '',
        isSaving: false,
        isDiscovering: false,

        wanTarget: '1.1.1.1',
        wanName: 'Cloudflare DNS',
        primaryHostUid: '',
        reportTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',

        basePriorityOptions: [
            { id: 'compute', label: 'Compute Core', triggers: ['proxmox', 'esxi'] },
            { id: 'storage', label: 'Storage Fleet', triggers: ['truenas', 'synology', 'qnap'] },
            { id: 'docker', label: 'Docker Fleet', triggers: ['portainer'] },
            { id: 'dns', label: 'DNS Sinkhole', triggers: ['pihole'] },
            { id: 'games', label: 'Game Fleet', triggers: ['pterodactyl'] },
            { id: 'media', label: 'Media Services', triggers: ['jellyfin', 'plex'] }
        ],
        hudPriorities: [],

        integrationCatalog: {
            proxmox: {
                label: 'Proxmox VE', desc: 'Hypervisor',
                hint: 'Requires a Proxmox API Token. Uncheck "Privilege Separation" when creating the token.',
                fields: [
                    { key: 'ip', label: 'IP / FQDN', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'token_id', label: 'Token ID', type: 'text', placeholder: 'root@pam!noc' },
                    { key: 'token_secret', label: 'Token Secret', type: 'password', placeholder: 'Token Secret' }
                ]
            },
            esxi: {
                label: 'VMware ESXi', desc: 'Hypervisor',
                hint: 'Requires vSphere REST API enabled on vCenter Server or compatible ESXi host.',
                fields: [
                    { key: 'ip', label: 'IP / FQDN', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'root' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            truenas: {
                label: 'TrueNAS', desc: 'Storage Array',
                hint: 'Generate a Bearer API Token via the TrueNAS Web UI (REST API v2.0).',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'token', label: 'API Token', type: 'password', placeholder: 'API Token' }
                ]
            },
            synology: {
                label: 'Synology', desc: 'Storage Array',
                hint: 'Admin DSM account enables volume disk usage; read-only monitors status & CPU/RAM.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x or https://nas:5001' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'admin' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            qnap: {
                label: 'QNAP', desc: 'Storage Array',
                hint: 'Provide the QNAP Web UI IP/URL (default port 8080) and credentials.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x or https://nas:8080' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'admin' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            portainer: {
                label: 'Portainer', desc: 'Docker Manager',
                hint: 'Generate an Access Token in Portainer User Settings for agentless Docker monitoring.',
                fields: [
                    { key: 'url', label: 'Portainer URL', type: 'text', placeholder: 'http://10.10.x.x:9000' },
                    { key: 'token', label: 'Access Token', type: 'password', placeholder: 'ptr_...' }
                ]
            },
            pterodactyl: {
                label: 'Pterodactyl', desc: 'Game Panel',
                hint: 'Generate a Client API Key (ptlc_...) in your Pterodactyl Account Settings.',
                fields: [
                    { key: 'url', label: 'Panel URL', type: 'text', placeholder: 'https://panel.example.com' },
                    { key: 'token', label: 'Client API Key', type: 'password', placeholder: 'ptlc_...' }
                ]
            },
            pihole: {
                label: 'Pi-Hole', desc: 'DNS Sinkhole',
                hint: 'Supports Pi-hole v6 (open or App Password) and v5 (API Token). Leave blank if open.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'app_password', label: 'App Password / Token', type: 'password', placeholder: 'Optional if open' }
                ]
            },
            jellyfin: {
                label: 'Jellyfin', desc: 'Media Server',
                hint: 'Create an API Key from Jellyfin Dashboard -> Advanced -> API Keys.',
                fields: [
                    { key: 'url', label: 'Server URL', type: 'text', placeholder: 'http://10.10.x.x:8096' },
                    { key: 'token', label: 'API Key', type: 'password', placeholder: 'API Key' }
                ]
            },
            plex: {
                label: 'Plex', desc: 'Media Server',
                hint: 'Provide your Plex Server URL and X-Plex-Token.',
                fields: [
                    { key: 'url', label: 'Server URL', type: 'text', placeholder: 'http://10.10.x.x:32400' },
                    { key: 'token', label: 'X-Plex-Token', type: 'password', placeholder: 'X-Plex-Token' }
                ]
            }
        },

        instances: [],
        notifications: { telegram_token: '', telegram_chat_id: '', discord_webhook_url: '' },

        discoveredTargets: [],
        proposedStacks: [],
        discoveryErrors: [],

        preFlightSummary: { activePlugins: 0, totalSensors: 0 },

        _handleUnauthorized() {
            this.jwtToken = '';
            sessionStorage.removeItem('noc_jwt');
            this.isDiscovering = false;
            this.isSaving = false;
            this.authError = "SESSION EXPIRED. PLEASE UNLOCK TO CONTINUE.";
            this.step = 1;
        },

        _genId() {
            return 'inst_' + Math.random().toString(16).slice(2, 10);
        },

        instanceCount(ptype) {
            return this.instances.filter(i => i.plugin_type === ptype).length;
        },

        addInstance(ptype) {
            const meta = this.integrationCatalog[ptype];
            if (!meta) return;
            const count = this.instanceCount(ptype);
            const data = {};
            meta.fields.forEach(f => { data[f.key] = ''; });
            this.instances.push({
                id: this._genId(),
                plugin_type: ptype,
                label: count > 0 ? `${meta.label} #${count + 1}` : meta.label,
                testStatus: '',
                testMessage: '',
                data: data
            });
            this.discoveryErrors = [];
        },

        removeInstance(instId) {
            this.instances = this.instances.filter(i => i.id !== instId);
            this.discoveryErrors = [];
        },

        async checkStatus() {
            try {
                const res = await fetch('/api/setup/status');
                const data = await res.json().catch(() => null);
                if (data) {
                    this.adminExists = data.admin_exists;
                    this.jwtToken = sessionStorage.getItem('noc_jwt') || '';
                    if (data.is_setup_complete) { window.location.href = '/'; }
                } else {
                    this.authError = "Backend provided invalid response.";
                }
            } catch (e) {
                this.authError = "Backend offline or starting up...";
            }
        },

        async createAdmin() {
            if (this.newPassword.length < 8) { this.authError = "PASSWORD MUST BE AT LEAST 8 CHARACTERS."; return; }
            if (this.newPassword !== this.confirmPassword) { this.authError = "PASSWORDS DO NOT MATCH."; return; }

            try {
                const res = await fetch('/api/setup/init', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: this.newPassword })
                });
                if (res.ok) {
                    const data = await res.json();
                    this.adminExists = true;
                    this.jwtToken = data.token;
                    this.authError = "";
                    sessionStorage.setItem('noc_jwt', this.jwtToken);
                    this.step = 2;
                } else {
                    const err = await res.json().catch(() => ({ detail: `HTTP Error ${res.status}` }));
                    this.authError = err.detail || "FAILED TO CREATE ACCOUNT.";
                }
            } catch (e) {
                this.authError = "NETWORK ERROR.";
            }
        },

        async validateAuth() {
            if (!this.loginPassword) { this.authError = "PASSWORD REQUIRED."; return; }
            this.authError = "VALIDATING...";
            try {
                const res = await fetch('/api/admin/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: this.loginPassword })
                });
                if (res.status === 401) {
                    this.authError = "INVALID MASTER PASSWORD.";
                } else if (res.status === 429) {
                    const err = await res.json().catch(() => ({}));
                    this.authError = (err.detail || "TOO MANY ATTEMPTS. PLEASE WAIT 60 SECONDS.").toUpperCase();
                } else if (res.ok) {
                    const data = await res.json();
                    this.jwtToken = data.token;
                    this.authError = "";
                    sessionStorage.setItem('noc_jwt', this.jwtToken);
                    this.step = 2;
                } else {
                    this.authError = "SERVER ERROR: Please try again.";
                }
            } catch (e) {
                this.authError = "NETWORK ERROR.";
            }
        },

        async testConnection(inst) {
            inst.testStatus = 'testing';
            inst.testMessage = 'Contacting Server...';

            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 15000);

            try {
                const res = await fetch('/api/setup/test-connection', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${this.jwtToken}` },
                    body: JSON.stringify({ plugin: inst.plugin_type, data: inst.data }),
                    signal: controller.signal
                });

                clearTimeout(timeoutId);
                if (res.status === 401) {
                    inst.testStatus = '';
                    inst.testMessage = '';
                    this._handleUnauthorized();
                    return;
                }

                const data = await res.json().catch(() => ({ status: 'error', detail: `HTTP ${res.status} Bad Response` }));
                if (data.status === 'success') {
                    inst.testStatus = 'success';
                    inst.testMessage = data.message;
                } else {
                    inst.testStatus = 'error';
                    inst.testMessage = data.detail || 'Connection Failed';
                }
            } catch (e) {
                clearTimeout(timeoutId);
                inst.testStatus = 'error';
                inst.testMessage = e.name === 'AbortError' ? "Request Timed Out" : "Backend Network Error";
            }
        },

        async runDiscovery() {
            this.isDiscovering = true;
            this.discoveryErrors = [];

            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), 45000);

            try {
                const payloadInstances = this.instances.map(i => ({
                    id: i.id,
                    plugin_type: i.plugin_type,
                    label: i.label,
                    is_legacy: false,
                    data: i.data
                }));

                const res = await fetch('/api/setup/discover', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${this.jwtToken}` },
                    body: JSON.stringify({ instances: payloadInstances }),
                    signal: controller.signal
                });

                clearTimeout(timeoutId);
                if (res.status === 401) {
                    this._handleUnauthorized();
                    return;
                }

                const data = await res.json().catch(() => ({ status: 'error', detail: `HTTP ${res.status} Bad Response` }));
                if (data.status === 'success') {
                    this.discoveredTargets = data.discovered || [];
                    this.proposedStacks = data.proposed_stacks || [];
                    if (data.errors && data.errors.length > 0) {
                        this.discoveryErrors = data.errors;
                    }

                    this.proposedStacks.forEach(stack => {
                        let child = this.discoveredTargets.find(t => t.uid === stack.child.uid);
                        if (child && !child.parent_uid) {
                            child.parent_uid = stack.parent.uid;
                            child.stack_group = stack.parent.name;
                        }
                    });
                    this.step = 4;
                } else {
                    this.discoveryErrors = [data.detail || "Invalid response from discovery engine."];
                }
            } catch (e) {
                clearTimeout(timeoutId);
                this.discoveryErrors = [e.name === 'AbortError' ? "Discovery timed out after 45 seconds." : "Failed to reach the local discovery engine. Check your API logs."];
            }
            this.isDiscovering = false;
        },

        get availablePriorities() {
            return this.basePriorityOptions.filter(opt =>
                this.instances.some(inst => opt.triggers.includes(inst.plugin_type))
            );
        },

        get discoveredHosts() {
            return this.discoveredTargets.filter(t => t.type === 'host');
        },

        prepareStep5() {
            this.hudPriorities = this.hudPriorities.filter(id => {
                const opt = this.basePriorityOptions.find(o => o.id === id);
                return opt && this.instances.some(inst => opt.triggers.includes(inst.plugin_type));
            });

            const availableIds = this.availablePriorities.map(p => p.id);
            if (availableIds.length > 0 && availableIds.length <= 2 && this.hudPriorities.length === 0) {
                this.hudPriorities = [...availableIds];
            }

            if (!this.primaryHostUid && this.discoveredHosts.length > 0) {
                const preferred = this.discoveredHosts.find(h => !h.uid.startsWith('truenas_')) || this.discoveredHosts[0];
                this.primaryHostUid = preferred.uid;
            }

            this.preFlightSummary.activePlugins = this.instances.length;
            this.preFlightSummary.totalSensors = this.discoveredTargets.length;
            this.step = 5;
        },

        togglePriority(id) {
            if (this.hudPriorities.includes(id)) {
                this.hudPriorities = this.hudPriorities.filter(p => p !== id);
            } else if (this.hudPriorities.length < 2) {
                this.hudPriorities.push(id);
            }
        },

        async finalizeSetup() {
            if (!this.wanTarget) { alert("Please provide a WAN Target IP."); this.step = 2; return; }
            this.isSaving = true;

            const payloadInstances = this.instances.map(i => ({
                id: i.id,
                plugin_type: i.plugin_type,
                label: i.label,
                is_legacy: false,
                data: i.data
            }));

            try {
                const res = await fetch('/api/setup/finalize', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${this.jwtToken}` },
                    body: JSON.stringify({
                        wan_target: this.wanTarget,
                        wan_name: this.wanName,
                        hud_priorities: this.hudPriorities,
                        primary_host_uid: this.primaryHostUid,
                        report_timezone: this.reportTimezone,
                        instances: payloadInstances,
                        notifications: this.notifications,
                        discovered_targets: this.discoveredTargets
                    })
                });

                if (res.status === 401) {
                    this._handleUnauthorized();
                    return;
                }

                if (res.ok) {
                    setTimeout(() => { window.location.href = '/'; }, 1000);
                } else {
                    const err = await res.json().catch(() => ({ detail: `HTTP Error ${res.status}` }));
                    alert(err.detail || "Setup failed.");
                    this.isSaving = false;
                }
            } catch (e) {
                alert("Network error. Could not connect to API.");
                this.isSaving = false;
            }
        }
    }
}







