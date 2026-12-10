function nocApp() {
    return {
        isLoading: true,
        isDisplayMode: false,
        targets: [],
        sparklines: {},
        pihole: {},
        piholeLoaded: false,
        piholeActive: false,
        sysTime: '--:--:--',
        serverTimeOffset: 0,
        isMuted: false,
        hudPriorities: [],
        primaryHostUid: '',
        selectedHostUid: '',
        hostUptimes: {},
        searchQuery: '',

        hostName: 'NO HOST',
        hostStatus: 'pending',
        hostCpu: 0,
        hostMemUsed: 0,
        hostMemTotal: 1,
        hostDiskUsed: 0,
        hostDiskTotal: 1,
        hostCpuThresh: 90.0,
        hostMemThresh: 90.0,
        hostRx: 0,
        hostTx: 0,
        hostUptime: 0,

        wanName: 'WAN ROUTING',
        wanPing: 0,
        wanLoss: 0.0,
        wanJitter: 0.0,
        wanStatus: 'pending',

        storageAgg: { used: 0, total: 0, percent: 0 },
        gameAgg: { online: 0, total: 0 },
        dockerAgg: { online: 0, total: 0 },
        mediaAgg: { online: 0, total: 0 },

        chartObj: null,

        activeView: 'overview',

        get viewTitle() {
            const map = {
                'overview': 'Fleet Overview',
                'compute': 'Compute & VMs',
                'storage': 'Storage Arrays',
                'apps': 'Apps & Network',
                'games': 'Game Fleet',
                'dormant': 'Dormant Infrastructure'
            };
            return map[this.activeView] || 'Fleet Overview';
        },

        serverNow() {
            return (Date.now() / 1000) + this.serverTimeOffset;
        },

        initApp() {
            const updateTime = () => { this.sysTime = new Date().toLocaleTimeString('en-US', { hour12: false }); };
            updateTime();
            setInterval(updateTime, 1000);

            const canvas = document.getElementById('wanChart');
            if (canvas && typeof Chart !== 'undefined') {
                const ctx = canvas.getContext('2d');
                this.chartObj = new Chart(ctx, {
                    type: 'line',
                    data: {
                        labels: Array(60).fill(''),
                        datasets: [{
                            data: Array(60).fill(0),
                            borderColor: '#39ff14',
                            backgroundColor: 'rgba(57, 255, 20, 0.15)',
                            borderWidth: 2, fill: true, tension: 0.3, pointRadius: 0
                        }]
                    },
                    options: {
                        responsive: true, maintainAspectRatio: false,
                        plugins: { legend: { display: false }, tooltip: { enabled: false } },
                        scales: { x: { display: false }, y: { display: false, min: 0, suggestedMax: 50 } },
                        animation: { duration: 0 }
                    }
                });
            }

            const minLoadTime = new Promise(resolve => setTimeout(resolve, 1200));
            const dataLoad = this.fetchData();

            const pollData = async () => {
                await this.fetchData();
                setTimeout(pollData, 10000);
            };

            Promise.all([minLoadTime, dataLoad]).then(() => {
                this.isLoading = false;
                this.$nextTick(() => { if (this.chartObj) this.chartObj.resize(); });
                setTimeout(pollData, 10000);
            });
        },

        toggleDisplayMode() {
            if (!document.fullscreenElement) {
                document.documentElement.requestFullscreen().catch(e => {
                    console.warn("Fullscreen request failed", e);
                });
            } else if (document.exitFullscreen) {
                document.exitFullscreen();
            }
        },

        scrollToGrid() {
            this.$nextTick(() => {
                if (window.innerWidth >= 768) {
                    const el = document.getElementById('grid-top');
                    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            });
        },

        hasPriority(key) {
            return this.hudPriorities.includes(key);
        },

        getHostUptime(uid) {
            if (uid && this.hostUptimes[uid]) return parseInt(this.hostUptimes[uid]) || 0;
            return 0;
        },

        _selectPrimaryHost(hosts) {
            if (!hosts || hosts.length === 0) return null;
            if (this.primaryHostUid) {
                const pinned = hosts.find(h => h.uid === this.primaryHostUid);
                if (pinned) return pinned;
            }
            const hypervisors = hosts.filter(h => !h.uid.startsWith('truenas_'));
            const pool = hypervisors.length > 0 ? hypervisors : hosts;
            return pool.find(h => h.status === 'running') || pool[0];
        },

        async fetchData() {
            try {
                const jwtToken = sessionStorage.getItem('noc_jwt') || '';
                const headers = jwtToken ? { 'Authorization': `Bearer ${jwtToken}` } : {};

                const res = await fetch('/api/live', { headers });

                if (res.status === 401 && jwtToken) {
                    sessionStorage.removeItem('noc_jwt');
                    return this.fetchData();
                }

                const json = await res.json();

                if (json.status === 'success') {
                    if (json.is_setup_complete === false) {
                        window.location.href = '/setup';
                        return;
                    }
                    if (typeof json.server_time === 'number') {
                        this.serverTimeOffset = json.server_time - (Date.now() / 1000);
                    }

                    this.targets = json.data || [];
                    this.sparklines = json.sparklines || {};
                    this.pihole = json.pihole || {};

                    const settings = json.settings || {};
                    this.isMuted = (settings.global_mute === '1');
                    this.hudPriorities = (settings.hud_priorities || '').split(',').filter(Boolean);
                    this.primaryHostUid = (settings.primary_host_uid || '').trim();
                    try {
                        this.hostUptimes = settings.host_uptimes ? JSON.parse(settings.host_uptimes) : {};
                    } catch (e) {
                        this.hostUptimes = {};
                    }

                    this.piholeLoaded = Object.keys(this.pihole).length > 0;
                    const ps = (this.pihole.status || '').toLowerCase();
                    const piholeTargets = this.targets.filter(t => t.uid.startsWith('pihole_') && t.is_enabled === 1);
                    const anyPiholeRunning = piholeTargets.some(t => t.status === 'running');
                    const isExplicitlyDisabled = ['disabled', 'inactive', 'paused', 'false'].includes(ps);
                    this.piholeActive = anyPiholeRunning &&
                        !isExplicitlyDisabled &&
                        (['enabled', 'active', 'blocking'].includes(ps) || (ps === '' && (this.pihole.queries_today || 0) > 0));

                    const enabledHosts = this.targets.filter(t => t.entity_type === 'host' && t.is_enabled === 1);
                    const host = this._selectPrimaryHost(enabledHosts);
                    this.selectedHostUid = host ? host.uid : '';

                    if (host) {
                        this.hostName = host.entity_name;
                        this.hostStatus = host.status || 'pending';
                        this.hostCpu = host.cpu_usage || 0;
                        this.hostMemUsed = host.mem_used || 0;
                        this.hostMemTotal = host.mem_total || 1;
                        this.hostDiskUsed = host.disk_used || 0;
                        this.hostDiskTotal = host.disk_total || 1;
                        this.hostCpuThresh = host.cpu_threshold || 90.0;
                        this.hostMemThresh = host.mem_threshold || 90.0;
                        this.hostRx = host.net_in || 0;
                        this.hostTx = host.net_out || 0;
                        this.hostUptime = this.getHostUptime(host.uid) || parseInt(settings.host_uptime || 0);
                    } else {
                        this.hostName = 'NO HOST';
                        this.hostStatus = 'pending';
                    }

                    const wans = this.targets.filter(t => t.uid === 'mnl_wan_primary' || (t.entity_type === 'network' && t.location === 'WAN'));
                    const wan = wans.length > 0 ? (wans.find(t => t.status === 'running') || wans[0]) : null;

                    if (wan) {
                        this.wanName = wan.entity_name;
                        this.wanPing = (wan.ping_ms || 0).toFixed(0);
                        this.wanStatus = wan.status || 'pending';
                        this.wanLoss = (wan.packet_loss || 0.0).toFixed(1);
                        this.wanJitter = (wan.jitter_ms || 0.0).toFixed(1);
                    } else {
                        this.wanName = 'WAN ROUTING';
                        this.wanPing = 0;
                        this.wanStatus = 'pending';
                        this.wanLoss = 0.0;
                        this.wanJitter = 0.0;
                    }

                    let sUsed = 0, sTot = 0, gOn = 0, gTot = 0, dOn = 0, dTot = 0, mOn = 0, mTot = 0;
                    this.targets.forEach(t => {
                        if (t.is_enabled === 1) {
                            if (t.entity_type === 'storage') {
                                sUsed += (t.disk_used || 0);
                                sTot += (t.disk_total || 0);
                            }
                            if (t.entity_type === 'game') {
                                gTot++;
                                if (t.status === 'running') gOn++;
                            }
                            if (t.uid.startsWith('dkr_')) {
                                dTot++;
                                if (t.status === 'running') dOn++;
                            }
                            if (t.uid.startsWith('app_jellyfin') || t.uid.startsWith('app_plex')) {
                                mTot++;
                                if (t.status === 'running') mOn++;
                            }
                        }
                    });

                    this.storageAgg = { used: sUsed, total: sTot, percent: sTot > 0 ? (sUsed / sTot) * 100 : 0 };
                    this.gameAgg = { online: gOn, total: gTot };
                    this.dockerAgg = { online: dOn, total: dTot };
                    this.mediaAgg = { online: mOn, total: mTot };

                    if (this.chartObj && json.wan_history && json.wan_history.length > 0) {
                        const padded = [...Array(Math.max(0, 60 - json.wan_history.length)).fill(0), ...json.wan_history];
                        this.chartObj.data.datasets[0].data = padded;
                        this.chartObj.data.datasets[0].borderColor = this.wanStatus === 'running' ? '#39ff14' : '#ef4444';
                        this.chartObj.data.datasets[0].backgroundColor = this.wanStatus === 'running' ? 'rgba(57, 255, 20, 0.15)' : 'rgba(239, 68, 68, 0.15)';
                        this.chartObj.update();
                        this.$nextTick(() => { if (this.chartObj) this.chartObj.resize(); });
                    }
                }
            } catch (e) {
                console.warn("NOC Background Poll Failed: ", e);
            }
        },

        isVerifying(t) {
            if (!t.down_since) return false;
            const downFor = this.serverNow() - t.down_since;
            return downFor >= 0 && downFor < 30;
        },

        isActiveAlert(t) {
            if (t.is_enabled === 0) return false;
            if (t.uid === 'mnl_wan_primary' || (t.entity_type === 'network' && t.location === 'WAN')) return false;

            if (t.parent_uid) {
                const parent = this.targets.find(p => p.uid === t.parent_uid);
                if (parent && parent.status === 'stopped') return false;
            }

            if (t.status === 'stopped') return true;

            const cpuThresh = t.cpu_threshold || 90.0;
            const memThresh = t.mem_threshold || 90.0;

            if (['host', 'vm', 'lxc', 'game'].includes(t.entity_type)) {
                if ((t.cpu_usage || 0) >= cpuThresh) return true;
                if ((t.mem_total || 0) > 0) {
                    const ramPct = ((t.mem_used || 0) / t.mem_total) * 100;
                    if (ramPct >= memThresh) return true;
                }
            }

            if (t.entity_type === 'storage' && (t.disk_total || 0) > 0) {
                const diskPct = ((t.disk_used || 0) / t.disk_total) * 100;
                if (diskPct >= memThresh) return true;
            }

            return false;
        },

        get fleetStatus() {
            const displayedTargets = this.targets.filter(t => {
                if (t.is_enabled === 0) return false;
                if (t.entity_type === 'network' && t.location === 'WAN') { return t.entity_name === this.wanName; }
                return true;
            });

            const totalActive = displayedTargets.length;
            const online = displayedTargets.filter(t => t.status === 'running').length;
            const offline = displayedTargets.filter(t => t.status === 'stopped' && !this.isVerifying(t)).length;
            const paused = this.targets.filter(t => t.is_enabled === 0).length;
            const alerts = this.activeAlerts.length;

            return { totalActive, online, offline, paused, alerts };
        },

        get activeAlerts() {
            return this.targets.filter(t => this.isActiveAlert(t));
        },

        get secondaryHosts() {
            return this.targets.filter(t => {
                if (t.is_enabled === 0 || t.entity_type !== 'host') return false;
                if (t.uid === this.selectedHostUid && this.hasPriority('compute')) return false;
                if (this.isActiveAlert(t)) return false;
                return true;
            });
        },

        get activeTargets() {
            return this.targets.filter(t => {
                if (t.is_enabled === 0) return false;
                if (t.entity_type === 'host') return false;
                if (t.uid === 'mnl_wan_primary' || (t.entity_type === 'network' && t.location === 'WAN')) return false;
                if (this.isActiveAlert(t)) return false;
                return true;
            });
        },

        get pausedTargets() {
            return this.targets.filter(t => t.is_enabled === 0);
        },

        get filteredTargets() {
            let list = this.activeTargets;
            if (this.activeView !== 'overview') {
                list = list.filter(t => {
                    if (this.activeView === 'compute') return ['vm', 'lxc'].includes(t.entity_type);
                    if (this.activeView === 'storage') return t.entity_type === 'storage';
                    if (this.activeView === 'apps') return ['app', 'http', 'network'].includes(t.entity_type);
                    if (this.activeView === 'games') return t.entity_type === 'game';
                    return false;
                });
            }
            const q = (!this.isDisplayMode && this.searchQuery) ? this.searchQuery.trim().toLowerCase() : '';
            if (q) {
                list = list.filter(t =>
                    t.entity_name.toLowerCase().includes(q) ||
                    (t.entity_type || '').toLowerCase().includes(q) ||
                    (t.stack_group || '').toLowerCase().includes(q) ||
                    (t.location || '').toLowerCase().includes(q)
                );
            }
            return list;
        },

        get mobileFourthTile() {
            if (this.hasPriority('dns')) {
                return {
                    label: 'DNS Sinkhole',
                    value: !this.piholeLoaded ? 'WAIT' : (this.piholeActive ? `${Math.round(this.pihole.ads_percentage || 0)}% BLK` : 'OFFLINE'),
                    sub: this.piholeLoaded ? `${(this.pihole.queries_today || 0).toLocaleString()} QRY` : 'Pending',
                    color: !this.piholeLoaded ? 'text-amber-400' : (this.piholeActive ? 'text-neon-green' : 'text-red-500')
                };
            }
            if (this.hasPriority('storage')) {
                return {
                    label: 'Storage Fleet',
                    value: this.storageAgg.total > 0 ? `${this.storageAgg.percent.toFixed(0)}%` : 'WAIT',
                    sub: this.storageAgg.total > 0 ? `${this.formatStorage(this.storageAgg.used)} / ${this.formatStorage(this.storageAgg.total)}` : 'Pending',
                    color: 'text-white'
                };
            }
            if (this.hasPriority('docker')) {
                return {
                    label: 'Docker Fleet',
                    value: this.dockerAgg.total > 0 ? `${this.dockerAgg.online}/${this.dockerAgg.total}` : 'WAIT',
                    sub: 'Containers Live',
                    color: this.dockerAgg.online === this.dockerAgg.total && this.dockerAgg.total > 0 ? 'text-neon-green' : 'text-amber-400'
                };
            }
            if (this.hasPriority('games')) {
                return {
                    label: 'Game Fleet',
                    value: this.gameAgg.total > 0 ? `${this.gameAgg.online}/${this.gameAgg.total}` : 'WAIT',
                    sub: 'Servers Online',
                    color: this.gameAgg.online === this.gameAgg.total && this.gameAgg.total > 0 ? 'text-neon-green' : 'text-amber-400'
                };
            }
            if (this.hasPriority('media')) {
                return {
                    label: 'Media Fleet',
                    value: this.mediaAgg.online > 0 ? 'ACTIVE' : 'IDLE',
                    sub: `${this.mediaAgg.total} Tracked`,
                    color: 'text-neon-purple'
                };
            }
            return {
                label: 'Storage Fleet',
                value: this.storageAgg.total > 0 ? `${this.storageAgg.percent.toFixed(0)}%` : 'N/A',
                sub: this.storageAgg.total > 0 ? this.formatStorage(this.storageAgg.total) + ' Total' : 'No Arrays',
                color: 'text-white'
            };
        },

        getSparklinePoints(t) {
            const dataObj = this.sparklines[t.uid];
            if (!dataObj) return '';
            const data = (t.entity_type === 'network' || t.entity_type === 'http') ? dataObj.ping : dataObj.cpu;
            if (!data || data.length === 0) return '';

            const max = Math.max(...data, 10);
            return data.map((val, i) => {
                const x = (i / Math.max(data.length - 1, 1)) * 100;
                const y = 30 - ((val / max) * 28);
                return `${x.toFixed(1)},${y.toFixed(1)}`;
            }).join(' ');
        },

        formatCpu(val) {
            const n = Number(val) || 0;
            if (n <= 0) return '0%';
            if (n < 10) return n.toFixed(1) + '%';
            return Math.round(n) + '%';
        },

        formatStorage(gb) {
            if (!gb) return '0G';
            if (gb >= 1000) return (gb / 1024).toFixed(2) + 'T';
            return gb.toFixed(1) + 'G';
        },

        formatSpeed(mbps) {
            const val = parseFloat(mbps) || 0;
            if (val >= 1.0) return val.toFixed(1) + ' MBPS';
            if (val > 0) return (val * 1024).toFixed(0) + ' KBPS';
            return '0 KBPS';
        },

        formatUptime(seconds) {
            if (!seconds || seconds == 0) return '0h 0m';
            const d = Math.floor(seconds / 86400);
            const h = Math.floor((seconds % 86400) / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            if (d > 0) return `${d}d ${h}h`;
            return `${h}h ${m}m`;
        },

        getCpuColor(val, threshold = 90.0) {
            if (val >= threshold) return '#ef4444';
            if (val >= (threshold * 0.8)) return '#f59e0b';
            return '#39ff14';
        },

        getRamColor(val, threshold = 90.0) {
            if (val >= threshold) return '#ef4444';
            if (val >= (threshold * 0.8)) return '#f59e0b';
            return '#39ff14';
        },

        getDialGradient(percent, color) {
            const raw = Number(percent) || 0;
            const p = raw > 0 ? Math.max(3, Math.min(raw, 100)) : 0;
            return `background: conic-gradient(${color} ${p}%, rgba(0, 0, 0, 1) ${p}%);`;
        },

        formatTime(timestamp) {
            if (!timestamp) return 'Unknown';
            const diff = Math.max(0, Math.floor(this.serverNow() - timestamp));
            const h = Math.floor(diff / 3600);
            const m = Math.floor((diff % 3600) / 60);
            if (h > 24) return Math.floor(h / 24) + 'd ' + (h % 24) + 'h';
            return (h > 0 ? h + 'h ' : '') + m + 'm';
        }
    }
}















