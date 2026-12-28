export const labels = {
  ARP_POISON_MITM: "ARP poisoning",
  TCP_SESSION_HIJACK: "TCP session hijack",
  ICMP_REDIRECT_POISON: "ICMP redirect",
  DNS_SPOOF_MITM: "DNS spoofing",
  ROGUE_DHCP_MITM: "Rogue DHCP",
  MAC_FLOOD_CAM_OVERFLOW: "MAC flooding",
  UDP_FLOOD: "UDP flooding"
};

export const scenarios = Object.keys(labels).slice(2);
export const detectorLabel = (key) => labels[key] ?? key;
export const samples = [
  {id: "SAMPLE-001", attack_class: "ROGUE_DHCP_MITM", severity: "HIGH", metric_name: "Untrusted DHCP offer", metric_value: 1, technique: "T1557.003", source: "172.28.0.66", timestamp: "2026-12-27T10:42:58Z"},
  {id: "SAMPLE-002", attack_class: "DNS_SPOOF_MITM", severity: "HIGH", metric_name: "DNS answer mismatch", metric_value: 1, technique: "T1557", source: "172.28.0.66", timestamp: "2026-12-27T10:41:27Z"},
  {id: "SAMPLE-003", attack_class: "UDP_FLOOD", severity: "MEDIUM", metric_name: "UDP packets/s", metric_value: 51, technique: "T1498.001", timestamp: "2026-12-27T10:39:10Z"}
];
export const sampleTopology = {
  nodes: [
    {id: "172.28.0.1", hostname: "aegisnet-gateway", role: "GATEWAY", can_block_ip: false},
    {id: "172.28.0.10", hostname: "victim-client", role: "CLIENT", can_block_ip: false},
    {id: "172.28.0.20", hostname: "target-server", role: "SERVER", can_block_ip: false},
    {id: "172.28.0.2", hostname: "blue-ai-defender", role: "DEFENDER", can_block_ip: false},
    {id: "172.28.0.66", hostname: "red-attacker", role: "UNTRUSTED", can_block_ip: true}
  ],
  edges: [
    {src: "172.28.0.10", dst: "172.28.0.20", label: "http-workload"},
    {src: "172.28.0.10", dst: "172.28.0.20", label: "udp-heartbeat"},
    {src: "172.28.0.66", dst: "172.28.0.20", label: "attack-path"},
    {src: "172.28.0.2", dst: "172.28.0.10", label: "monitor"},
    {src: "172.28.0.2", dst: "172.28.0.20", label: "monitor"},
    {src: "172.28.0.2", dst: "172.28.0.66", label: "enforce"}
  ]
};
export const sampleResults = {
  detectors: [{attack_class: "UDP_FLOOD", hits: 20, trials: 20, recall_pct: 100, replay_mttd_ms: 0.07}],
  ablation: {case_count: 29, methods: [
    {name: "Rule-only", correct: 29},
    {name: "Vector top-k", correct: 28},
    {name: "SERA-IDS", correct: 19}
  ]}
};
