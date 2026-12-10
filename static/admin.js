function adminApp() {
    return {
        isLoading: true,
        isAuthenticated: false,
        jwtToken: '',
        password: '',
        targets: [],
        logs: [],
        settings: { global_mute: '0', hud_priorities: '', primary_host_uid: '' },

        activeView: 'infrastructure',

        // Sensor Modal
        isSensorModalOpen: false,
        isEditing: false,

        // Multi-Instance Integration State & Modal
        instances: [],
        notifications: { telegram_token: '', telegram_chat_id: '', discord_webhook_url: '' },
        isIntegrationModalOpen: false,
        editingInstanceId: '',
        instForm: { plugin_type: 'proxmox', label: '', data: {} },
        instTestStatus: '',
        instTestMessage: '',
        isSavingInstance: false,
        isSavingNotifications: false,

        isSavingHud: false,
        isSavingReport: false,
        isScanning: false,

        searchQuery: '',
        typeFilter: 'all',

        integrationCatalog: {
            proxmox: {
                label: 'Proxmox VE', category: 'Hypervisor',
                hint: 'Create an API Token in Proxmox UI and uncheck "Privilege Separation".',
                fields: [
                    { key: 'ip', label: 'IP / Hostname', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'token_id', label: 'Token ID', type: 'text', placeholder: 'root@pam!noc' },
                    { key: 'token_secret', label: 'Token Secret', type: 'password', placeholder: 'Secret UUID' }
                ]
            },
            esxi: {
                label: 'VMware ESXi / vCenter', category: 'Hypervisor',
                hint: 'Requires vSphere REST API enabled on vCenter Server or compatible ESXi host.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'administrator@vsphere.local' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            truenas: {
                label: 'TrueNAS Storage', category: 'Storage',
                hint: 'Generate a Bearer API Token in TrueNAS Web UI (REST API v2.0).',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'token', label: 'API Token', type: 'password', placeholder: 'API Key' }
                ]
            },
            synology: {
                label: 'Synology DSM', category: 'Storage',
                hint: 'Admin DSM account enables volume capacity metrics; read-only monitors status & CPU/RAM.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x or https://nas:5001' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'admin' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            qnap: {
                label: 'QNAP QTS', category: 'Storage',
                hint: 'Provide the QNAP Web UI address (default port 8080) and credentials.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname / URL', type: 'text', placeholder: '10.10.x.x or https://nas:8080' },
                    { key: 'user', label: 'Username', type: 'text', placeholder: 'admin' },
                    { key: 'password', label: 'Password', type: 'password', placeholder: 'Password' }
                ]
            },
            portainer: {
                label: 'Portainer (Docker)', category: 'Containers',
                hint: 'Generate an Access Token in Portainer User Settings for agentless Docker monitoring.',
                fields: [
                    { key: 'url', label: 'Portainer URL', type: 'text', placeholder: 'http://10.10.x.x:9000' },
                    { key: 'token', label: 'Access Token', type: 'password', placeholder: 'ptr_...' }
                ]
            },
            pterodactyl: {
                label: 'Pterodactyl Panel', category: 'Game Servers',
                hint: 'Use a Client API Key (ptlc_...) from your Pterodactyl Account Settings.',
                fields: [
                    { key: 'url', label: 'Panel URL', type: 'text', placeholder: 'https://panel.example.com' },
                    { key: 'token', label: 'Client API Key', type: 'password', placeholder: 'ptlc_...' }
                ]
            },
            pihole: {
                label: 'Pi-Hole DNS', category: 'DNS Sinkhole',
                hint: 'Supports Pi-hole v6 (open or App Password) and v5 (API Token). Leave password blank if open.',
                fields: [
                    { key: 'ip', label: 'IP / Hostname', type: 'text', placeholder: '10.10.x.x' },
                    { key: 'app_password', label: 'App Password / Token', type: 'password', placeholder: 'Optional if open' }
                ]
            },
            jellyfin: {
                label: 'Jellyfin Media', category: 'Media',
                hint: 'Create an API Key in Jellyfin Dashboard -> Advanced -> API Keys.',
                fields: [
                    { key: 'url', label: 'Server URL', type: 'text', placeholder: 'http://10.10.x.x:8096' },
                    { key: 'token', label: 'API Key', type: 'password', placeholder: 'API Key' }
                ]
            },
            plex: {
                label: 'Plex Media', category: 'Media',
                hint: 'Provide your Plex Server URL and X-Plex-Token.',
                fields: [
                    { key: 'url', label: 'Server URL', type: 'text', placeholder: 'http://10.10.x.x:32400' },
                    { key: 'token', label: 'X-Plex-Token', type: 'password', placeholder: 'X-Plex-Token' }
                ]
            }
        },

        basePriorityOptions: [
            { id: 'compute', label: 'Compute Core', triggers: ['proxmox', 'esxi'] },
            { id: 'storage', label: 'Storage Fleet', triggers: ['truenas', 'synology', 'qnap'] },
            { id: 'docker', label: 'Docker Fleet', triggers: ['portainer'] },
            { id: 'dns', label: 'DNS Sinkhole', triggers: ['pihole'] },
            { id: 'games', label: 'Game Fleet', triggers: ['pterodactyl'] },
            { id: 'media', label: 'Media Services', triggers: ['jellyfin', 'plex'] }
        ],
        hudPriorities: [],
        primaryHostUid: '',

        newReportTime: '08:00',
        reportConfig: {
            enabled: true,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
            times: ['08:00', '20:00'],
            sections: {
                wan: true, compute: true, storage: true, vms_lxc: true, apps_web: true, games: true, history_24h: true
            }
        },

        form: {
            uid: '', name: '', entity_type: '', target_address: '', port: '',
            cooldown_interval: 3600, cpu_threshold: 90.0, mem_threshold: 90.0,
            location: 'Local', parent_uid: '', stack_group: ''
        },

        get filteredTargets() {
            let list = this.targets;
            if (this.typeFilter === 'host') list = list.filter(t => t.entity_type === 'host');
            else if (this.typeFilter === 'compute') list = list.filter(t => ['vm', 'lxc'].includes(t.entity_type));
            else if (this.typeFilter === 'storage') list = list.filter(t => t.entity_type === 'storage');
            else if (this.typeFilter === 'apps') list = list.filter(t => ['app', 'http', 'network'].includes(t.entity_type));
            else if (this.typeFilter === 'game') list = list.filter(t => t.entity_type === 'game');
            else if (this.typeFilter === 'paused') list = list.filter(t => t.is_enabled === 0);

            if (!this.searchQuery) return list;
            const q = this.searchQuery.toLowerCase();
            return list.filter(t =>
                t.entity_name.toLowerCase().includes(q) ||
                (t.target_address || '').toLowerCase().includes(q) ||
                (t.location || '').toLowerCase().includes(q) ||
                (t.stack_group || '').toLowerCase().includes(q) ||
                t.entity_type.toLowerCase().includes(q)
            );
        },

        get potentialParents() {
            return this.targets.filter(t => ['host', 'vm', 'lxc'].includes(t.entity_type) && t.uid !== this.form.uid);
        },

        get hostTargets() {
            return this.targets.filter(t => t.entity_type === 'host');
        },

        get availablePriorities() {
            return this.basePriorityOptions.filter(opt =>
                this.instances.some(inst => opt.triggers.includes(inst.plugin_type))
            );
        },

        get activeCatalogEntry() {
            return this.integrationCatalog[this.instForm.plugin_type] || this.integrationCatalog.proxmox;
        },

        getInstanceEndpoint(inst) {
            const d = inst.data || {};
            return d.ip || d.url || 'Configured';
        },

        updateStackGroup() {
            if (!this.form.parent_uid) {
                this.form.stack_group = '';
                return;
            }
            const p = this.potentialParents.find(x => x.uid === this.form.parent_uid);
            if (p) this.form.stack_group = p.entity_name;
        },

        isAutoDiscovered() {
            return this.form.uid !== '' && !this.form.uid.startsWith('mnl_');
        },

        getCooldownText(seconds) {
            const s = parseInt(seconds) || 3600;
            if (s === 600) return "10M";
            if (s === 1200) return "20M";
            if (s === 3600) return "1H";
            if (s === 14400) return "4H";
            if (s === 86400) return "24H";
            return s + "S";
        },

        formatLogTime(ts) {
            const d = new Date(ts + 'Z');
            return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) + ' ' + d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
        },

        async checkAuth() {
            this.jwtToken = sessionStorage.getItem('noc_jwt') || '';
            if (this.jwtToken) {
                try {
                    const res = await fetch('/api/live', { headers: { 'Authorization': `Bearer ${this.jwtToken}` } });
                    if (res.ok) {
                        this.isAuthenticated = true;
                        this.finalizeLoad();
                        return;
                    } else if (res.status === 401) {
                        this.lockConsole();
                    }
                } catch (e) {
                    console.warn("Network offline during auth check.");
                }
            }
            this.isLoading = false;
        },

        async login() {
            if (!this.password) return;
            try {
                const res = await fetch('/api/admin/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password: this.password })
                });
                if (res.ok) {
                    const json = await res.json();
                    this.isAuthenticated = true;
                    this.jwtToken = json.token;
                    sessionStorage.setItem('noc_jwt', this.jwtToken);
                    this.password = '';
                    this.finalizeLoad();
                } else {
                    const err = await res.json().catch(() => ({}));
                    alert(err.detail || "Authentication Failed. Invalid Master Password.");
                    this.isLoading = false;
                }
            } catch (e) {
                alert("Connection failed. Backend is offline.");
                this.isLoading = false;
            }
        },

        lockConsole() {
            this.isAuthenticated = false;
            this.jwtToken = '';
            this.password = '';
            sessionStorage.removeItem('noc_jwt');
        },

        finalizeLoad() {
            const minLoadTime = new Promise(resolve => setTimeout(resolve, 700));
            const fetch1 = this.fetchData().catch(e => console.warn(e));
            const fetch2 = this.fetchLogs().catch(e => console.warn(e));
            const fetch3 = this.loadIntegrations().catch(e => console.warn(e));

            Promise.all([minLoadTime, fetch1, fetch2, fetch3])
                .then(() => { this.isLoading = false; })
                .catch(() => { this.isLoading = false; });
        },

        async fetchData() {
            try {
                const res = await fetch('/api/live', { headers: { 'Authorization': `Bearer ${this.jwtToken}` } });
                if (res.status === 401) { this.lockConsole(); return; }
                const json = await res.json();
                if (json.status === 'success') {
                    this.targets = json.data || [];
                    this.settings = json.settings || { global_mute: '0', hud_priorities: '', primary_host_uid: '' };
                    this.hudPriorities = this.settings.hud_priorities ? this.settings.hud_priorities.split(',').filter(Boolean) : [];
                    this.primaryHostUid = this.settings.primary_host_uid || '';
                }
            } catch (e) {
                console.warn("Failed to fetch live data.");
            }
        },

        async fetchLogs() {
            if (!this.isAuthenticated) return;
            try {
                const res = await fetch('/api/admin/events', { headers: { 'Authorization': `Bearer ${this.jwtToken}` } });
                if (res.status === 401) { this.lockConsole(); return; }
                const json = await res.json();
                if (json.status === 'success') this.logs = json.data || [];
            } catch (e) {
                console.warn("Failed to fetch logs.");
            }
        },

        async loadIntegrations() {
            try {
                const res = await fetch('/api/admin/integrations', { headers: { 'Authorization': `Bearer ${this.jwtToken}` } });
                if (res.status === 401) { this.lockConsole(); return; }
                const json = await res.json();
                if (json.status === 'success') {
                    this.instances = json.instances || [];
                    this.notifications = json.notifications || { telegram_token: '', telegram_chat_id: '', discord_webhook_url: '' };
                    if (json.report_config) {
                        this.reportConfig = {
                            enabled: json.report_config.enabled !== false,
                            timezone: json.report_config.timezone || 'UTC',
                            times: Array.isArray(json.report_config.times) ? [...json.report_config.times] : ['08:00', '20:00'],
                            sections: {
                                wan: true, compute: true, storage: true, vms_lxc: true, apps_web: true, games: true, history_24h: true,
                                ...(json.report_config.sections || {})
                            }
                        };
                    }
                    if (typeof json.primary_host_uid === 'string') {
                        this.primaryHostUid = json.primary_host_uid;
                    }
                }
            } catch (e) {
                console.warn("Failed to fetch integrations.");
            }
        },

        async _api(endpoint, payload = null, method = 'POST') {
            try {
                const opts = {
                    method: method,
                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${this.jwtToken}` }
                };
                if (payload !== null && method !== 'GET') {
                    opts.body = JSON.stringify(payload);
                }
                const res = await fetch(endpoint, opts);
                if (res.status === 401) {
                    this.lockConsole();
                    return false;
                }
                if (!res.ok) {
                    const json = await res.json().catch(() => ({ detail: `HTTP Error ${res.status}` }));
                    alert("System Error: " + (json.detail || "Request Failed"));
                    return false;
                }
                return true;
            } catch (e) {
                alert("Network Error: Could not connect to API.");
                return false;
            }
        },

        // ---- Multi-Instance Integration CRUD ----
        openAddIntegrationModal(ptype = 'proxmox') {
            this.editingInstanceId = '';
            this.instTestStatus = '';
            this.instTestMessage = '';
            this.instForm.plugin_type = ptype;
            this.onIntegrationTypeChange();
            this.isIntegrationModalOpen = true;
        },

        onIntegrationTypeChange() {
            const entry = this.activeCatalogEntry;
            const sameCount = this.instances.filter(i => i.plugin_type === this.instForm.plugin_type).length;
            this.instForm.label = sameCount > 0 ? `${entry.label} #${sameCount + 1}` : entry.label;
            const emptyData = {};
            entry.fields.forEach(f => { emptyData[f.key] = ''; });
            this.instForm.data = emptyData;
            this.instTestStatus = '';
            this.instTestMessage = '';
        },

        openEditIntegrationModal(inst) {
            this.editingInstanceId = inst.id;
            this.instTestStatus = '';
            this.instTestMessage = '';
            const entry = this.integrationCatalog[inst.plugin_type];
            const dataCopy = {};
            if (entry) {
                entry.fields.forEach(f => { dataCopy[f.key] = (inst.data && inst.data[f.key]) || ''; });
            }
            this.instForm = {
                plugin_type: inst.plugin_type,
                label: inst.label,
                data: dataCopy
            };
            this.isIntegrationModalOpen = true;
        },

        async testIntegrationInstance() {
            this.instTestStatus = 'testing';
            this.instTestMessage = 'Testing connection...';
            try {
                const res = await fetch('/api/setup/test-connection', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${this.jwtToken}` },
                    body: JSON.stringify({
                        plugin: this.instForm.plugin_type,
                        data: this.instForm.data,
                        instance_id: this.editingInstanceId || null
                    })
                });
                if (res.status === 401) { this.lockConsole(); return; }
                const data = await res.json().catch(() => ({ status: 'error', detail: `HTTP ${res.status}` }));
                if (data.status === 'success') {
                    this.instTestStatus = 'success';
                    this.instTestMessage = data.message || 'Connected!';
                } else {
                    this.instTestStatus = 'error';
                    this.instTestMessage = data.detail || 'Connection Failed';
                }
            } catch (e) {
                this.instTestStatus = 'error';
                this.instTestMessage = 'Network Error';
            }
        },

        async saveIntegrationInstance() {
            this.isSavingInstance = true;
            let ok = false;
            if (this.editingInstanceId) {
                ok = await this._api(`/api/admin/integrations/${this.editingInstanceId}`, {
                    label: this.instForm.label,
                    data: this.instForm.data
                }, 'PUT');
            } else {
                ok = await this._api('/api/admin/integrations', {
                    plugin_type: this.instForm.plugin_type,
                    label: this.instForm.label,
                    data: this.instForm.data
                }, 'POST');
            }
            this.isSavingInstance = false;
            if (ok) {
                this.isIntegrationModalOpen = false;
                await this.loadIntegrations();
                if (!this.editingInstanceId) {
                    if (confirm("Integration added! Run Topology Scan now to discover its nodes?")) {
                        this.scanDevices();
                    }
                }
            }
        },

        async deleteIntegrationInstance(inst) {
            if (!confirm(`Remove "${inst.label}" and clean up its monitored sensors?`)) return;
            const ok = await this._api(`/api/admin/integrations/${inst.id}?delete_targets=true`, null, 'DELETE');
            if (ok) {
                await this.loadIntegrations();
                await this.fetchData();
            }
        },

        async saveNotifications() {
            this.isSavingNotifications = true;
            const ok = await this._api('/api/admin/notifications', this.notifications, 'POST');
            this.isSavingNotifications = false;
            if (ok) {
                alert("Notification Channels Updated.");
                await this.loadIntegrations();
            }
        },

        // ---- Action Center & Settings ----
        togglePriority(id) {
            if (this.hudPriorities.includes(id)) {
                this.hudPriorities = this.hudPriorities.filter(p => p !== id);
            } else if (this.hudPriorities.length < 2) {
                this.hudPriorities.push(id);
            }
        },

        async saveHudPriorities() {
            this.isSavingHud = true;
            const ok = await this._api('/api/admin/sys-settings', {
                hud_priorities: this.hudPriorities,
                primary_host_uid: this.primaryHostUid
            });
            this.isSavingHud = false;
            if (ok) {
                alert("Display Layout & Primary Host Updated.");
                this.fetchData();
            }
        },

        addReportTime() {
            const t = (this.newReportTime || '').trim();
            if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(t)) {
                alert("Please enter a valid 24-hour time (HH:MM).");
                return;
            }
            if (!this.reportConfig.times.includes(t)) {
                this.reportConfig.times.push(t);
                this.reportConfig.times.sort();
            }
        },

        removeReportTime(t) {
            this.reportConfig.times = this.reportConfig.times.filter(x => x !== t);
        },

        detectLocalTimezone() {
            const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
            if (tz) this.reportConfig.timezone = tz;
        },

        async saveReportConfig() {
            this.isSavingReport = true;
            const ok = await this._api('/api/admin/sys-settings', { report_config: this.reportConfig });
            this.isSavingReport = false;
            if (ok) alert("Report Schedule & Content Saved.");
        },

        async scanDevices() {
            this.isScanning = true;
            try {
                const res = await fetch('/api/admin/scan-devices', {
                    method: 'POST',
                    headers: { 'Authorization': `Bearer ${this.jwtToken}` }
                });
                if (res.status === 401) { this.lockConsole(); this.isScanning = false; return; }
                if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
                const data = await res.json();
                if (data.status === 'success') {
                    let msg = `Topology Scan Complete.\nAdded ${data.added_count} new sensor(s).`;
                    if (data.errors && data.errors.length > 0) {
                        msg += `\n\nWarnings:\n- ` + data.errors.join('\n- ');
                    }
                    alert(msg);
                    this.fetchData();
                } else {
                    alert("Scan failed: " + data.detail);
                }
            } catch (e) {
                alert("Network error occurred during topology scan.");
            }
            this.isScanning = false;
        },

        async forcePoll() {
            if (await this._api('/api/admin/force-poll', {})) {
                alert("NETWORK PING COMMAND ISSUED.");
                setTimeout(() => { this.fetchData(); this.fetchLogs(); }, 2000);
            }
        },

        async triggerReport() {
            if (await this._api('/api/admin/trigger-report', {})) {
                alert("STATUS REPORT DISPATCHED TO MESSAGING CHANNELS.");
                setTimeout(() => { this.fetchLogs(); }, 2000);
            }
        },

        async toggleMute() {
            const newState = this.settings.global_mute === '1' ? 0 : 1;
            if (await this._api('/api/admin/sys-settings', { global_mute: newState })) this.fetchData();
        },

        // ---- Sensor CRUD ----
        async toggleTarget(t) {
            if (await this._api('/api/admin/toggle', { uid: t.uid })) {
                this.fetchData();
                setTimeout(() => this.fetchLogs(), 1500);
            }
        },

        async deleteTarget(t) {
            if (!confirm(`DELETE "${t.entity_name}" FROM MONITORING?`)) return;
            if (await this._api('/api/admin/targets', { uid: t.uid }, 'DELETE')) this.fetchData();
        },

        openNewSensorForm() {
            this.isEditing = false;
            this.form = {
                uid: '', name: '', entity_type: '', target_address: '', port: '',
                cooldown_interval: 3600, cpu_threshold: 90.0, mem_threshold: 90.0,
                location: 'Local', parent_uid: '', stack_group: ''
            };
            this.isSensorModalOpen = true;
        },

        editTarget(t) {
            this.isEditing = true;
            this.form = {
                uid: t.uid,
                name: t.entity_name,
                entity_type: t.entity_type,
                target_address: t.target_address || '',
                port: t.port || '',
                cooldown_interval: t.cooldown_interval || 3600,
                cpu_threshold: t.cpu_threshold || 90.0,
                mem_threshold: t.mem_threshold || 90.0,
                location: t.location || 'Local',
                parent_uid: t.parent_uid || '',
                stack_group: t.stack_group || ''
            };
            this.isSensorModalOpen = true;
        },

        async saveTarget() {
            if ((!this.isEditing || !this.isAutoDiscovered()) && !(this.form.target_address || '').trim()) {
                alert("Please enter a Target IP / Hostname or URL.");
                return;
            }
            if (!this.form.port) this.form.port = 0;
            this.form.cooldown_interval = parseInt(this.form.cooldown_interval);
            this.form.cpu_threshold = parseFloat(this.form.cpu_threshold || 90.0);
            this.form.mem_threshold = parseFloat(this.form.mem_threshold || 90.0);

            let success = false;
            if (this.isEditing) success = await this._api('/api/admin/targets', this.form, 'PUT');
            else success = await this._api('/api/admin/targets', this.form, 'POST');

            if (success) {
                this.isSensorModalOpen = false;
                this.fetchData();
            }
        }
    }
}







