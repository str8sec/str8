# Modul NixOS untuk soar-agent (agen ringan SOAR, alternatif Wazuh Agent).
#
# Kenapa modul, bukan .deb seperti workstation lain:
#   - NixOS tidak punya dpkg, dan /usr/local tidak dikelola deklaratif.
#   - Binary prebuilt di repo ter-link ke glibc /nix/store (bukan musl), jadi bisa
#     rusak kena `nix-collect-garbage`. Dengan buildRustPackage, seluruh
#     dependency runtime masuk closure sistem dan ikut ter-rebuild.
#
# Pakai di /etc/nixos/configuration.nix:
#
#   imports = [ /path/to/soar-project/deploy/nixos/soar-agent.nix ];
#
#   services.soar-agent = {
#     enable = true;
#     agentId = "002";
#     agentName = "workstation-nixos";
#     server = "192.0.2.10";
#     packageSource = /path/to/soar-project/agent-rs;
#   };
#
# Lalu: sudo nixos-rebuild switch --flake /etc/nixos#<hostname>
# Token polling disimpan di /etc/soar-agent/fleet.token (mode 0600).

{ config, lib, pkgs, ... }:

let
  cfg = config.services.soar-agent;

  soar-agent = pkgs.rustPlatform.buildRustPackage {
    pname = "soar-agent";
    version = "0.4.0";
    # Tanpa filter, target/ (hasil build cargo, bisa >10 GB) ikut tersalin ke
    # /nix/store pada setiap rebuild.
    src = lib.cleanSourceWith {
      src = cfg.packageSource;
      filter = path: type: !(type == "directory" && baseNameOf path == "target");
    };
    cargoLock.lockFile = cfg.packageSource + "/Cargo.lock";
    nativeBuildInputs = [ pkgs.pkg-config ];
    # cargoUseSystemLibs memaksa AWS_LC_SYS_USE_SYSTEM=1; kompilasi aws-lc-sys dari vendor Cargo.lock.
    dontCargoUseSystemLibs = true;
    # butuh network untuk test integrasi; binernya sendiri tidak butuh test.
    doCheck = false;
    meta = {
      description = "Agen ringan SOAR Rust - pantau file, hitung hash, POST ke n8n";
      license = lib.licenses.gpl2Only;
      mainProgram = "soar-agent";
    };
  };

  resolvedWebhook =
    if cfg.webhookUrl != null then
      cfg.webhookUrl
    else if cfg.useFleetRelay then
      "http://${cfg.server}:${toString cfg.fleetPort}/api/agent/webhook/alert"
    else
      "http://${cfg.server}:${toString cfg.n8nPort}/webhook/wazuh-alert";

  resolvedPhishingWebhook =
    if cfg.phishingWebhookUrl != null then
      cfg.phishingWebhookUrl
    else if cfg.useFleetRelay then
      "http://${cfg.server}:${toString cfg.fleetPort}/api/agent/webhook/phishing"
    else
      "http://${cfg.server}:${toString cfg.n8nPort}/webhook/wazuh-phishing";

  args = [
    "${soar-agent}/bin/soar-agent"
    "--webhook" resolvedWebhook
    "--phishing-webhook" resolvedPhishingWebhook
    "--agent-id" cfg.agentId
    "--agent-name" cfg.agentName
    "--fleet-url" "http://${cfg.server}:${toString cfg.fleetPort}/api/heartbeat"
    "--heartbeat-secs" (toString cfg.heartbeatSecs)
    "--scan-interval-secs" (toString cfg.scanIntervalSecs)
    "--listen-port" (toString cfg.listenPort)
  ] ++ lib.optional (cfg.watch != [ ]) "--watch" ++ lib.optional (cfg.watch != [ ]) (lib.concatStringsSep "," cfg.watch);
in
{
  options.services.soar-agent = {
    enable = lib.mkEnableOption "SOAR agen ringan Rust (alternatif Wazuh Agent)";

    packageSource = lib.mkOption {
      type = lib.types.path;
      example = "/opt/soar-project/agent-rs";
      description = "Direktori sumber agent-rs (berisi Cargo.toml + Cargo.lock).";
    };

    agentId = lib.mkOption {
      type = lib.types.str;
      default = "002";
      description = "ID unik agent, muncul di Fleet Monitor & callback HITL.";
    };

    agentName = lib.mkOption {
      type = lib.types.str;
      default = "nixos-endpoint";
      description = "Nama agent yang tampil di dashboard.";
    };

    server = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "Alamat server SOAR (host yang menjalankan fleet-monitor / orchestrator).";
    };

    useFleetRelay = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Kirim event alert/phishing lewat relay authenticated fleet-monitor (:8080/api/agent/webhook/*); matikan hanya jika memakai n8n langsung di n8nPort.";
    };

    webhookUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Override URL penuh webhook alert (opsional, mengesampingkan useFleetRelay/n8nPort).";
    };

    phishingWebhookUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Override URL penuh webhook phishing (opsional, mengesampingkan useFleetRelay/n8nPort).";
    };

    n8nPort = lib.mkOption {
      type = lib.types.port;
      default = 5678;
      description = "Port n8n legacy saat useFleetRelay = false.";
    };

    fleetPort = lib.mkOption {
      type = lib.types.port;
      default = 8080;
      description = "Port fleet-monitor (/api/heartbeat dan /api/agent/webhook/*).";
    };

    fleetPollTokenFile = lib.mkOption {
      type = lib.types.path;
      default = "/etc/soar-agent/fleet.token";
      description = "File token polling agent, mode 0600.";
    };

    heartbeatSecs = lib.mkOption {
      type = lib.types.ints.positive;
      default = 60;
      description = "Interval heartbeat ke Fleet Monitor (detik).";
    };

    scanIntervalSecs = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 21600;
      description = "Interval scan terjadwal --scan-roots dalam detik (0 = nonaktif).";
    };

    listenPort = lib.mkOption {
      type = lib.types.port;
      default = 8787;
      description = "Port lokal untuk endpoint /quarantine.";
    };

    watch = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Path tambahan yang dipantau (dipisah koma saat diteruskan ke binary).
        Kosong = pakai default binary: $HOME/Downloads + $HOME/Desktop.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "soar-agent";
      description = ''
        User yang menjalankan agent. Harus user pemilik file yang dipantau,
        karena default watch path diturunkan dari $HOME.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    users.users = lib.mkIf (cfg.user == "soar-agent") {
      soar-agent = {
        isSystemUser = true;
        group = "soar-agent";
        home = "/var/lib/soar-agent";
        createHome = true;
      };
    };

    users.groups = lib.mkIf (cfg.user == "soar-agent") {
      soar-agent = { };
    };

    systemd.services.soar-agent = {
      description = "SOAR Agen Ringan Rust (alternatif Wazuh Agent)";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];

      environment = {
        RUST_LOG = "info";
        HOME = config.users.users.${cfg.user}.home;
        SOAR_FLEET_POLL_TOKEN_FILE = cfg.fleetPollTokenFile;
      };

      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = config.users.users.${cfg.user}.group;
        # Argumen dibangun di Nix, bukan lewat EnvironmentFile, supaya seluruh
        # konfigurasi deklaratif di satu tempat (cara NixOS).
        ExecStart = lib.concatStringsSep " " args;
        Restart = "always";
        RestartSec = 5;
        NoNewPrivileges = true;
        # Karantina bisa jatuh ke /var/ossec/quarantine atau /tmp/soar-quarantine,
        # jadi TIDAK pakai PrivateTmp supaya hasilnya tetap terlihat dari luar.
        ProtectHome = false; # perlu baca ~/Downloads & ~/Desktop
      };
    };
  };
}
