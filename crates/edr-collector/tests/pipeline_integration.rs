use edr_common::{ContainerResolveMethod, Event, EventSource, EventType, SensorHealthReport};
use std::fs;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn end_to_end_phase1_collector_pipeline() {
    let tmp = tempdir().unwrap();

    // 1. Build a simulated /proc tree with:
    //    - PID 2000 inside a LiveKit Docker container (cgroup v2)
    //    - PID 4120 already exited (ENOENT), whose PPID 2000 IS inside the container
    //    - PID 500 on host ssh.service
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(proc_root.join("2000")).unwrap();
    fs::write(
        proc_root.join("2000/cgroup"),
        "0::/system.slice/docker-a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890.scope\n",
    )
    .unwrap();

    fs::create_dir_all(proc_root.join("500")).unwrap();
    fs::write(
        proc_root.join("500/cgroup"),
        "0::/system.slice/ssh.service\n",
    )
    .unwrap();

    // 2. Write synthetic audit.log covering container execve (short-lived ENOENT fallback),
    //    host persistence file modify, priv_esc, and audit config tampering.
    let audit_log = tmp.path().join("audit.log");
    fs::write(
        &audit_log,
        concat!(
            "type=SYSCALL msg=audit(1735394400.100:10): arch=c000003e syscall=59 success=yes exit=0 pid=4120 ppid=2000 uid=0 euid=0 exe=\"/bin/sh\" key=\"edr_exec\"\n",
            "type=EXECVE msg=audit(1735394400.100:10): argc=3 a0=\"/bin/sh\" a1=\"-c\" a2=\"id\"\n",
            "type=PROCTITLE msg=audit(1735394400.100:10): proctitle=2F62696E2F7368002D63006964\n",
            "type=SYSCALL msg=audit(1735394401.200:11): arch=c000003e syscall=257 success=yes exit=3 pid=500 ppid=1 uid=0 euid=0 exe=\"/usr/bin/tee\" key=\"edr_persist\"\n",
            "type=PATH msg=audit(1735394401.200:11): item=0 name=\"/etc/ld.so.preload\" nametype=CREATE\n",
            "type=PROCTITLE msg=audit(1735394401.200:11): proctitle=746565002F6574632F6C642E736F2E7072656C6F6164\n",
            "type=CONFIG_CHANGE msg=audit(1735394402.000:12): auid=0 ses=1 op=remove_rule key=\"edr_exec\" res=1\n"
        ),
    )
    .unwrap();

    // 3. Write synthetic journald SSH auth log.
    let journal_log = tmp.path().join("journal.jsonl");
    fs::write(
        &journal_log,
        "{\"__REALTIME_TIMESTAMP\":\"1735394403000000\",\"_PID\":\"500\",\"_UID\":\"0\",\"_EXE\":\"/usr/sbin/sshd\",\"_SYSTEMD_UNIT\":\"ssh.service\",\"MESSAGE\":\"Failed password for root from 203.0.113.99 port 55111 ssh2\"}\n",
    )
    .unwrap();

    let out_jsonl = tmp.path().join("events.jsonl");
    let health_json = tmp.path().join("health.json");

    let bin = env!("CARGO_BIN_EXE_edr-collector");
    let status = Command::new(bin)
        .args([
            "--audit-log",
            audit_log.to_str().unwrap(),
            "--journal-input",
            journal_log.to_str().unwrap(),
            "--output",
            out_jsonl.to_str().unwrap(),
            "--health-output",
            health_json.to_str().unwrap(),
            "--proc-root",
            proc_root.to_str().unwrap(),
            "--host-tag",
            "vds-ci-01",
            "--once",
        ])
        .status()
        .expect("failed to execute edr-collector binary");

    assert!(status.success());

    let raw_out = fs::read_to_string(&out_jsonl).unwrap();
    let events: Vec<Event> = raw_out
        .lines()
        .map(|l| serde_json::from_str::<Event>(l).unwrap())
        .collect();

    assert_eq!(events.len(), 4);

    // Journald SSH auth event
    assert_eq!(events[0].source, EventSource::Journald);
    assert_eq!(events[0].event_type, EventType::AuthEvent);
    assert_eq!(events[0].target.src_ip.as_deref(), Some("203.0.113.99"));

    // Container shell exec resolved via PPID fallback!
    assert_eq!(events[1].source, EventSource::Auditd);
    assert_eq!(events[1].event_type, EventType::ProcessExec);
    assert!(events[1].container.in_container);
    assert_eq!(
        events[1].container.container_id.as_deref(),
        Some("a1b2c3d4e5f6")
    );
    assert_eq!(
        events[1].container.resolved_via,
        ContainerResolveMethod::ProcPpid
    );

    // Persistence file modify on host
    assert_eq!(events[2].event_type, EventType::FileModify);
    assert_eq!(events[2].target.path.as_deref(), Some("/etc/ld.so.preload"));
    assert!(!events[2].container.in_container);

    // Audit config tampering alert
    assert_eq!(events[3].event_type, EventType::HealthAlert);

    // Health report snapshot exists and records ENOENT rate (1 of 2 lookups = 50%)
    let health_str = fs::read_to_string(&health_json).unwrap();
    let health: SensorHealthReport = serde_json::from_str(&health_str).unwrap();
    assert_eq!(health.host, "vds-ci-01");
    assert_eq!(health.proc_lookups, 2);
    assert_eq!(health.proc_enoent, 1);
    assert!((health.enoent_rate_pct - 50.0).abs() < 0.01);
}
