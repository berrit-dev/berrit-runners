{
  pkgs,
  nixosModule,
  berrit-runner,
  berrit-mock-server,
}:
let
  alphaId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819201";
  betaId = "0193b4c8-7f2e-7a51-9c3d-5e6f70819202";
in
pkgs.testers.runNixOSTest {
  name = "berrit-runner-nixos-vm";

  nodes.runner =
    { pkgs, ... }:
    {
      imports = [ nixosModule ];

      virtualisation = {
        memorySize = 1024;
        cores = 2;
      };

      environment.systemPackages = [ pkgs.curl ];

      # Pre-provision alpha and beta's private keys (and alpha's runnerIdFile) as 0400 root:root
      # inside /run/secrets/{alpha,beta} so the unprivileged runner users can ONLY read them via
      # systemd LoadCredential.
      systemd.services.berrit-test-seed-secrets = {
        description = "Seed root-only runtime secrets for alpha and beta runner VM test";
        before = [
          "berrit-mock-server.service"
          "berrit-runner-alpha.service"
          "berrit-runner-beta.service"
        ];
        requiredBy = [
          "berrit-mock-server.service"
          "berrit-runner-alpha.service"
          "berrit-runner-beta.service"
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        script = ''
          set -euo pipefail
          install -d -m 0700 -o root -g root /run/secrets/alpha
          ${berrit-runner}/bin/berrit-runner keygen --output-dir /run/secrets/alpha --if-missing
          chmod 0400 /run/secrets/alpha/ml.key /run/secrets/alpha/ed.key
          printf '%s\n' '${alphaId}' > /run/secrets/alpha/runner-id
          chmod 0400 /run/secrets/alpha/runner-id

          install -d -m 0700 -o root -g root /run/secrets/beta
          ${berrit-runner}/bin/berrit-runner keygen --output-dir /run/secrets/beta --if-missing
          chmod 0400 /run/secrets/beta/ml.key /run/secrets/beta/ed.key
        '';
      };

      systemd.services.berrit-mock-server = {
        description = "Local mock Berrit server for NixOS VM integration test";
        wantedBy = [ "multi-user.target" ];
        after = [
          "network.target"
          "berrit-test-seed-secrets.service"
        ];
        wants = [ "berrit-test-seed-secrets.service" ];
        path = [
          pkgs.git
          pkgs.coreutils
        ];
        serviceConfig = {
          Type = "simple";
          StateDirectory = "berrit-mock-server";
          ExecStart = "${berrit-mock-server}/bin/berrit-mock-server --listen 127.0.0.1:8080 --git-root /var/lib/berrit-mock-server/git --seed-repo acme/demo --runner ${alphaId}:/run/secrets/alpha/ml.pub:/run/secrets/alpha/ed.pub --runner ${betaId}:/run/secrets/beta/ml.pub:/run/secrets/beta/ed.pub";
          Restart = "on-failure";
          RestartSec = "1s";
        };
      };

      services.berrit-runner.instances = {
        alpha = {
          package = berrit-runner;
          serverUrl = "http://127.0.0.1:8080";
          runnerIdFile = "/run/secrets/alpha/runner-id";
          mlDsaKeyFile = "/run/secrets/alpha/ml.key";
          ed25519KeyFile = "/run/secrets/alpha/ed.key";
          isolation.mode = "process-group";
          heartbeatSeconds = 2;
          pollTimeoutSeconds = 2;
          shutdownGraceSeconds = 10;
          extraEnvironment = {
            RUST_LOG = "info";
            DAEMON_ONLY_SENTINEL = "super-secret-daemon-only-value";
          };
        };

        beta = {
          package = berrit-runner;
          serverUrl = "http://127.0.0.1:8080";
          runnerId = betaId;
          mlDsaKeyFile = "/run/secrets/beta/ml.key";
          ed25519KeyFile = "/run/secrets/beta/ed.key";
          isolation.mode = "bubblewrap";
          heartbeatSeconds = 2;
          pollTimeoutSeconds = 2;
          shutdownGraceSeconds = 10;
        };
      };

      systemd.services.berrit-runner-alpha.after = [ "berrit-mock-server.service" ];
      systemd.services.berrit-runner-beta.after = [ "berrit-mock-server.service" ];
    };

  testScript = ''
    import json
    import shlex
    import time

    ALPHA_ID = "${alphaId}"
    BETA_ID = "${betaId}"

    def get_status():
        raw = runner.succeed("curl -fsS http://127.0.0.1:8080/_test/status")
        return json.loads(raw)

    def post_json(path, payload):
        body = shlex.quote(json.dumps(payload))
        raw = runner.succeed(
            f"curl -fsS -X POST -H 'Content-Type: application/json' -d {body} http://127.0.0.1:8080{path}"
        )
        return json.loads(raw)

    def wait_for_job(job_id, timeout_secs=45):
        deadline = time.monotonic() + timeout_secs
        while time.monotonic() < deadline:
            status = get_status()
            job = status["jobs"].get(str(job_id))
            if job is not None and job["state"] == "ended":
                return job
            time.sleep(0.25)
        raise AssertionError(f"timed out waiting for job {job_id}; status={get_status()}")

    runner.start()
    runner.wait_for_unit("berrit-mock-server.service")
    runner.wait_until_succeeds("curl -fsS http://127.0.0.1:8080/_test/health")
    runner.wait_for_unit("berrit-runner-alpha.service")
    runner.wait_for_unit("berrit-runner-beta.service")

    # 1. Verify alpha and beta authenticated via real ML-DSA-65 + Ed25519 signatures using LoadCredential.
    for runner_id, label in [(ALPHA_ID, "alpha"), (BETA_ID, "beta")]:
        runner.wait_until_succeeds(
            f"curl -fsS http://127.0.0.1:8080/_test/status | grep -q '\"{runner_id}\"'"
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            st = get_status()
            if st["runners"].get(runner_id, {}).get("handshakes", 0) >= 1:
                break
            time.sleep(0.25)
        else:
            raise AssertionError(f"{label} did not complete handshake: {get_status()}")

    # 2. Verify secret isolation: unprivileged runner users CANNOT read /run/secrets directly.
    runner.fail("su -s /bin/sh berrit-runner-alpha -c 'cat /run/secrets/alpha/ml.key'")
    runner.fail("su -s /bin/sh berrit-runner-alpha -c 'cat /run/secrets/alpha/runner-id'")
    runner.fail("su -s /bin/sh berrit-runner-beta -c 'cat /run/secrets/beta/ml.key'")
    runner.fail("su -s /bin/sh berrit-runner-beta -c 'cat /run/secrets/beta/ed.key'")

    # 3. Verify systemd hardening properties, absence of ExecStartPre, daemon extraEnvironment, and directory permissions.
    alpha_props = runner.succeed(
        "systemctl show -p NoNewPrivileges -p ProtectSystem -p RestrictNamespaces -p KillMode -p Environment berrit-runner-alpha.service"
    )
    assert "NoNewPrivileges=yes" in alpha_props, alpha_props
    assert "ProtectSystem=strict" in alpha_props, alpha_props
    assert "RestrictNamespaces=yes" in alpha_props, alpha_props
    assert "KillMode=mixed" in alpha_props, alpha_props
    assert "DAEMON_ONLY_SENTINEL=super-secret-daemon-only-value" in alpha_props, alpha_props
    assert runner.succeed("systemctl show -p ExecStartPre --value berrit-runner-alpha.service").strip() == ""

    beta_props = runner.succeed(
        "systemctl show -p NoNewPrivileges -p ProtectSystem -p RestrictNamespaces -p KillMode berrit-runner-beta.service"
    )
    assert "NoNewPrivileges=yes" in beta_props, beta_props
    assert "ProtectSystem=strict" in beta_props, beta_props
    assert "RestrictNamespaces=no" in beta_props, beta_props
    assert "KillMode=mixed" in beta_props, beta_props
    assert runner.succeed("systemctl show -p ExecStartPre --value berrit-runner-beta.service").strip() == ""

    assert runner.succeed("stat -c '%a %U:%G' /var/lib/berrit-runner").strip() == "755 root:root"
    assert (
        runner.succeed("stat -c '%a %U:%G' /var/lib/berrit-runner/alpha").strip()
        == "700 berrit-runner-alpha:berrit-runner-alpha"
    )
    assert (
        runner.succeed("stat -c '%a %U:%G' /var/lib/berrit-runner/beta").strip()
        == "700 berrit-runner-beta:berrit-runner-beta"
    )
    runner.fail("test -e /var/lib/berrit-runner/beta/keys")

    # 4. Verify generated /nix/store TOML files contain zero secret material.
    for unit, forbidden in [
        ("berrit-runner-alpha.service", [ALPHA_ID, "/run/secrets", "ml_dsa_key_file", "ed25519_key_file", "runner_id_file", "BEGIN PRIVATE KEY"]),
        ("berrit-runner-beta.service", ["/run/secrets", "ml_dsa_key_file", "ed25519_key_file", "runner_id_file", "BEGIN PRIVATE KEY"]),
    ]:
        exec_line = runner.succeed(f"systemctl show -p ExecStart --value {unit}")
        toml_paths = [tok.strip(" ;}") for tok in exec_line.split() if tok.strip(" ;}").endswith(".toml")]
        assert len(toml_paths) == 1, f"expected 1 toml path in {exec_line}"
        toml_text = runner.succeed(f"cat {shlex.quote(toml_paths[0])}")
        for needle in forbidden:
            assert needle not in toml_text, f"secret/forbidden token {needle!r} leaked into {toml_paths[0]}: {toml_text}"

    # 5. Execute Job 1 on alpha (process-group): verify nix & direnv work under ProtectSystem=strict,
    #    deterministic work/slot-0/repo checkout path, daemon-only extraEnvironment vars are scrubbed
    #    from jobs, cache populates (with historical mtime), and OIDC token is masked.
    alpha_oidc_1 = "eyJ_ALPHA_SECRET_OIDC_TOKEN_11111"
    alpha_cred_1 = "berrit_alpha_cred_1"
    post_json("/_test/jobs", {
        "runner_id": ALPHA_ID,
        "id": 1,
        "repo": "acme/demo",
        "cache_paths": ["target"],
        "keep_scopes": ["acme/demo"],
        "oidc_token": alpha_oidc_1,
        "credential": alpha_cred_1,
        "run": (
            "printf 'PWD=%s\\n' \"$PWD\" && "
            "printf 'leak' > untracked-leak.txt && "
            "nix --version && "
            "printf 'DIRENV_VER=%s\\n' \"$(direnv --version)\" && "
            "test -z \"$DAEMON_ONLY_SENTINEL\" && "
            "test -z \"$RUST_LOG\" && "
            "printf 'DAEMON_SCRUBBED=yes\\n' && "
            "mkdir -p target && printf 'alpha-cached-v1' > target/artifact.txt && "
            "touch -d @1700000000 target/artifact.txt && "
            "printf 'OIDC=%s\\n' \"$BERRIT_OIDC_TOKEN\" && cat hello.txt"
        ),
    })
    job1 = wait_for_job(1)
    assert job1["exit"] == 0 and job1["error"] is None, job1
    assert "PWD=/var/lib/berrit-runner/alpha/work/slot-0/repo\n" in job1["combined_log"], job1
    assert "nix (Nix)" in job1["combined_log"], job1
    assert "DIRENV_VER=" in job1["combined_log"] and "DIRENV_VER=\n" not in job1["combined_log"], job1
    assert "DAEMON_SCRUBBED=yes" in job1["combined_log"], job1
    assert "super-secret-daemon-only-value" not in job1["combined_log"], job1
    assert "hello-from-mock-repo" in job1["combined_log"], job1
    assert "OIDC=***" in job1["combined_log"], job1
    assert alpha_oidc_1 not in job1["combined_log"], job1
    assert alpha_oidc_1 not in job1["streamed_log"], job1
    assert alpha_cred_1 not in job1["combined_log"], job1

    # 6. Execute Job 2 on alpha: verify identical slot-0/repo path, untracked files wiped,
    #    cached artifact restored with preserved mtime, and masking.
    alpha_oidc_2 = "eyJ_ALPHA_SECRET_OIDC_TOKEN_22222"
    alpha_cred_2 = "berrit_alpha_cred_2"
    post_json("/_test/jobs", {
        "runner_id": ALPHA_ID,
        "id": 2,
        "repo": "acme/demo",
        "cache_paths": ["target"],
        "keep_scopes": ["acme/demo"],
        "oidc_token": alpha_oidc_2,
        "credential": alpha_cred_2,
        "run": (
            "printf 'PWD=%s\\n' \"$PWD\" && "
            "! test -e untracked-leak.txt && printf 'WIPED=yes\\n' && "
            "printf 'RESTORED=%s\\nMTIME=%s\\nOIDC2=%s\\n' "
            "\"$(cat target/artifact.txt)\" \"$(stat -c '%Y' target/artifact.txt)\" \"$BERRIT_OIDC_TOKEN\""
        ),
    })
    job2 = wait_for_job(2)
    assert job2["exit"] == 0 and job2["error"] is None, job2
    assert "##[group]Restore cache" in job2["combined_log"], job2
    assert "PWD=/var/lib/berrit-runner/alpha/work/slot-0/repo\n" in job2["combined_log"], job2
    assert "WIPED=yes" in job2["combined_log"], job2
    assert "RESTORED=alpha-cached-v1" in job2["combined_log"], job2
    assert "MTIME=1700000000" in job2["combined_log"], job2
    assert "OIDC2=***" in job2["combined_log"], job2
    assert alpha_oidc_2 not in job2["combined_log"], job2
    assert alpha_cred_2 not in job2["combined_log"], job2

    # 7. Execute Job 3 on beta (real Bubblewrap sandbox under strict systemd hardening).
    beta_oidc = "eyJ_BETA_BWRAP_SECRET_OIDC_33333"
    beta_cred = "berrit_beta_cred_3"
    post_json("/_test/jobs", {
        "runner_id": BETA_ID,
        "id": 3,
        "repo": "acme/demo",
        "oidc_token": beta_oidc,
        "credential": beta_cred,
        "run": (
            "printf 'PWD=%s\\n' \"$PWD\" && "
            "test \"$PWD\" = /workspace && "
            "printf 'ALT=%s\\n' \"$(cat .git/objects/info/alternates)\" && "
            "test \"$(cat .git/objects/info/alternates)\" = /run/berrit-git-objects && "
            "git rev-parse HEAD && "
            "git status --short && "
            "git log -1 --format='COMMIT:%s' && "
            "nix --version && "
            "direnv --version && "
            "! test -e /run/secrets/beta/ml.key && "
            "! test -e /run/secrets && "
            "! test -e /var/lib/berrit-runner/alpha && "
            "! test -e /var/lib/berrit-runner/beta && "
            "! test -e /run/credentials && "
            "printf 'BWRAP_ISOLATION_OK=yes\\n' && "
            "grep -zaq \"^BERRIT_OIDC_TOKEN=$BERRIT_OIDC_TOKEN$\" /proc/self/environ && "
            "printf 'ENVIRON_OK=yes\\nOIDC_LEN=%s\\nMASK=%s\\n' \"''${#BERRIT_OIDC_TOKEN}\" \"$BERRIT_OIDC_TOKEN\" && "
            "touch .bwrap-ready && "
            "{ i=0; while [ ! -f .bwrap-go ] && [ \"$i\" -lt 300 ]; do sleep 0.1; i=$((i + 1)); done; test -f .bwrap-go; }"
        ),
    })

    # Wait deterministically for Job 3 to reach its ready barrier inside Bubblewrap,
    # then observe the live bwrap /proc/<pid>/cmdline on the host and release Job 3.
    ready_file = None
    probe_deadline = time.monotonic() + 30
    while time.monotonic() < probe_deadline:
        rc, out = runner.execute(
            "for p in /var/lib/berrit-runner/beta/work/job-3-*/repo/.bwrap-ready; do "
            "  if [ -f \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; "
            "done; exit 1"
        )
        if rc == 0 and out.strip():
            ready_file = out.strip().splitlines()[0]
            break
        st = get_status()
        if st["jobs"].get("3", {}).get("state") == "ended":
            raise AssertionError(f"job 3 ended before .bwrap-ready appeared: {st['jobs']['3']}")
        time.sleep(0.1)

    assert ready_file is not None, f"timed out waiting for job 3 .bwrap-ready marker: {get_status()}"
    go_file = f"{ready_file.rsplit('/', 1)[0]}/.bwrap-go"
    go_written = False
    try:
        out = runner.succeed(
            "for f in /proc/[0-9]*/cmdline; do "
            "  args=$(tr '\\0' '\\n' < \"$f\" 2>/dev/null || true); "
            "  first=$(printf '%s\\n' \"$args\" | head -n 1); "
            "  case \"$first\" in bwrap|*/bwrap) "
            "    case \"$args\" in *job-3-*) printf '%s\\n' \"$args\"; exit 0 ;; esac ;; "
            "  esac; "
            "done; exit 1"
        )
        observed_bwrap = out.splitlines()
        assert "--args" in observed_bwrap, f"bwrap must pass env via --args <fd>: {observed_bwrap}"
        assert "/run/berrit-git-objects" in observed_bwrap, f"bwrap must bind git objects to /run/berrit-git-objects: {observed_bwrap}"
        assert "/workspace" in observed_bwrap, f"bwrap must bind workdir to /workspace: {observed_bwrap}"
        assert "--setenv" not in observed_bwrap, f"bwrap cmdline must not contain --setenv: {observed_bwrap}"
        assert "--clearenv" not in observed_bwrap, f"bwrap cmdline must not contain --clearenv: {observed_bwrap}"
        assert all(beta_oidc not in arg for arg in observed_bwrap), f"bwrap cmdline leaked OIDC token: {observed_bwrap}"
        assert all(beta_cred not in arg for arg in observed_bwrap), f"bwrap cmdline leaked git cred: {observed_bwrap}"
    finally:
        rc, _ = runner.execute(
            f"install -m 0644 -o berrit-runner-beta -g berrit-runner-beta /dev/null {shlex.quote(go_file)}"
        )
        go_written = rc == 0
    assert go_written, f"failed to create release marker {go_file}"

    job3 = wait_for_job(3)
    assert job3["exit"] == 0 and job3["error"] is None, job3
    assert "PWD=/workspace\n" in job3["combined_log"], job3
    assert "ALT=/run/berrit-git-objects\n" in job3["combined_log"], job3
    assert "COMMIT:initial demo commit" in job3["combined_log"], job3
    assert "nix (Nix)" in job3["combined_log"], job3
    assert "BWRAP_ISOLATION_OK=yes" in job3["combined_log"], job3
    assert "ENVIRON_OK=yes" in job3["combined_log"], job3
    assert f"OIDC_LEN={len(beta_oidc)}" in job3["combined_log"], job3
    assert "MASK=***" in job3["combined_log"], job3
    assert beta_oidc not in job3["combined_log"], job3
    assert beta_cred not in job3["combined_log"], job3

    # 8. Verify clean systemd shutdown without hanging and without unregistering persistent runners.
    runner.succeed("systemctl stop berrit-runner-alpha.service berrit-runner-beta.service")
    assert runner.succeed("systemctl is-active berrit-runner-alpha.service || true").strip() == "inactive"
    assert runner.succeed("systemctl is-active berrit-runner-beta.service || true").strip() == "inactive"

    final_status = get_status()
    assert final_status["runners"][ALPHA_ID]["delete_calls"] == 0, final_status
    assert final_status["runners"][BETA_ID]["delete_calls"] == 0, final_status
    assert final_status["git_requests"] >= 3, final_status
  '';
}
