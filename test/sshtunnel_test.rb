# frozen_string_literal: true

require_relative "helper"
require "naaf/config_builder"
require "tempfile"
require "json"

SSH_PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h"
SSH_PUB_2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAg7y/w4LdD8GkslHR6hzYMksA/+e9Z6/fIGuNICmKhT"

describe "SSH tunnel transport" do
  before do
    @db = reset_db!(
      server_pubkey: "SRVPUB", server_ip: "10.8.0.1",
      endpoint_v4: "203.0.113.5", listen_port: 51820, mtu: 1420,
      wg_subnet: "10.8.0.0/24", dns_domain: "vpn"
    )
    id = make_client(@db, name: "laptop", wg_ip: "10.8.0.2", pubkey: "LAPPUB", psk: "LAPPSK")
    @db[:clients].where(id: id).update(ssh_pubkey: SSH_PUB)
    @client = @db[:clients][id: id]
  end

  def build(flavor, **opts)
    Naaf::ConfigBuilder.new(@db, @client).render(flavor, **opts)
  end

  def hooks(conf)
    conf.scan(/^(?:PreUp|PostDown) = (.*)$/).flatten
  end

  def bash_error(script)
    Tempfile.create("naaf-hook") do |f|
      f.write(script)
      f.flush
      out = IO.popen(["bash", "-n", f.path], err: [:child, :out], &:read)
      $?.success? ? nil : out.strip
    end
  end

  def render_error(flavor)
    build(flavor)
    nil
  rescue ArgumentError => e
    e.message
  end

  it "hides the ssh flavors unless NAAF_SSHTUNNEL_ENABLED=1" do
    expect(Naaf::ConfigBuilder.sshtunnel?).to be == false
    expect(Naaf::ConfigBuilder.available?("split-ssh")).to be == false
    expect(render_error("split-ssh")).to be =~ /NAAF_SSHTUNNEL_ENABLED/
  end

  it "offers ssh flavors when SSH is on and wstunnel is off" do
    ENV["NAAF_SSHTUNNEL_ENABLED"] = "1"
    expect(Naaf::ConfigBuilder.wstunnel?).to be == false
    expect(Naaf::ConfigBuilder.available?("split-ssh")).to be == true
    expect(Naaf::ConfigBuilder.available?("split-ws")).to be == false
    with_host_key_file do
      conf = build("split-ssh")
      expect(conf).to be(:include?, "udp2tcp --udp-listen 127.0.0.1:51820")
      expect(hooks(conf).join.include?("wstunnel client")).to be == false
    end
  ensure
    ENV.delete("NAAF_SSHTUNNEL_ENABLED")
  end

  it "refuses to render when the client has no SSH public key" do
    @db[:clients].where(id: @client[:id]).update(ssh_pubkey: nil)
    @client = @db[:clients][id: @client[:id]]
    with_sshtunnel do
      expect(render_error("split-ssh")).to be =~ /no SSH public key/
    end
  end

  it "split-ssh keeps split AllowedIPs and DNS, and only changes the transport" do
    with_sshtunnel do
      split = build("split")
      ssh = build("split-ssh")
      expect(ssh[/^AllowedIPs = .*/]).to be == split[/^AllowedIPs = .*/]
      expect(ssh).to be(:include?, "DNS = 10.8.0.1")
      expect(ssh).to be(:include?, "PresharedKey = LAPPSK")
      expect(ssh).to be(:include?, "Endpoint = 127.0.0.1:51820")
      expect(ssh).to be(:include?, "MTU = 1280")
      expect(ssh.include?("Endpoint = 203.0.113.5")).to be == false
    end
  end

  it "split-ssh-nodns is split-ssh minus the DNS line, hooks identical" do
    with_sshtunnel do
      ssh = build("split-ssh")
      nd = build("split-ssh-nodns")
      expect(nd.include?("DNS =")).to be == false
      expect(hooks(nd)).to be == hooks(ssh)
    end
  end

  it "opens an SSH local forward then a local udp2tcp relay" do
    with_sshtunnel do
      conf = build("split-ssh")
      h = hooks(conf)
      expect(h.size).to be == 5
      h.each { |hook| expect(bash_error(hook)).to be_nil }
      expect(h[1]).to be(:include?, "ssh -N -T")
      expect(h[1]).to be(:include?, "-L 127.0.0.1:18443:127.0.0.1:41222")
      expect(h[1]).to be(:include?, "naaf-tunnel@203.0.113.5")
      expect(h[1]).to be(:include?, "-i /etc/wireguard/naaf-sshtunnel")
      expect(h[1]).to be(:include?, "StrictHostKeyChecking=yes")
      expect(h[1]).to be(:include?, "HostKeyAlgorithms=ssh-ed25519")
      expect(h[1]).to be(:include?,
        "KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com")
      expect(h[1]).to be(:include?, "BatchMode=yes")
      expect(h[1]).to be(:include?, "ExitOnForwardFailure=yes")
      expect(h[1]).to be(:include?, "ServerAliveInterval=25")
      expect(h[1].include?("accept-new")).to be == false
      expect(h[1]).to be(:include?, "umask 077")
      expect(h[1]).to be(:include?, "203.0.113.5 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAg7y/w4LdD8GkslHR6hzYMksA/+e9Z6/fIGuNICmKhT")
      expect(h[1]).to be(:include?, "[203.0.113.5]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAg7y/w4LdD8GkslHR6hzYMksA/+e9Z6/fIGuNICmKhT")
      expect(h[1]).to be(:include?, ">/var/run/naaf-sshtunnel-known_hosts")
      expect(h[2]).to be(:include?, "udp2tcp --udp-listen 127.0.0.1:51820 --tcp-forward 127.0.0.1:18443")
      expect(h[2].include?("wstunnel")).to be == false
      expect(h.join.include?("wstunnel client")).to be == false
      expect(h[3]).to be(:include?, "udp2tcp")
      expect(h[4]).to be(:include?, "ssh")
    end
  end

  it "lets NAAF_SSHTUNNEL_RELAY_PORT move only the hub side of the SSH forward" do
    with_sshtunnel("NAAF_SSHTUNNEL_RELAY_PORT" => "41223") do
      preup = hooks(build("split-ssh"))[1]
      expect(preup).to be(:include?, "-L 127.0.0.1:18443:127.0.0.1:41223")
    end
  end

  it "refuses a default extra route and a route covering the endpoint" do
    @db[:extra_routes].insert(client_id: nil, cidr: "0.0.0.0/0")
    with_sshtunnel do
      expect(render_error("split-ssh")).to be =~ /default route/
    end
    @db[:extra_routes].update(cidr: "203.0.113.0/24")
    with_sshtunnel do
      expect(render_error("split-ssh")).to be =~ /contains the endpoint address/
    end
  end

  it "refuses to render when the hub host key cannot be read" do
    with_sshtunnel do
      with_host_key_file(nil) do
        expect(render_error("split-ssh")).to be =~ /host key .* missing or unreadable/
      end
    end
  end

  it "refuses a host key file that is not an ed25519 public key" do
    with_sshtunnel do
      with_host_key_file("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC not-ed25519") do
        expect(render_error("split-ssh")).to be =~ /host key .* missing or malformed/
      end
    end
  end

  it "pins endpoint_host in known_hosts when the settings row has one" do
    @db[:settings].update(endpoint_host: "vpn.example.com")
    with_sshtunnel do
      preup = hooks(build("split-ssh"))[1]
      expect(preup).to be(:include?, "vpn.example.com ssh-ed25519 ")
      expect(preup).to be(:include?, "[vpn.example.com]:22 ssh-ed25519 ")
    end
  end

  it "refuses a second instance in the guard hook" do
    with_sshtunnel do
      guard = hooks(build("split-ssh")).first
      expect(guard).to be(:include?, "already running")
      expect(guard).to be(:include?, "/etc/wireguard/naaf-sshtunnel")
      expect(guard).to be(:include?, "udp2tcp")
      expect(guard.include?("wstunnel is not on PATH")).to be == false
      expect(guard.include?("%i")).to be == false
    end
  end
end

describe "AuthorizedKeysCommand projection" do
  def script_path
    File.expand_path("../bin/naaf-authorized-keys", __dir__)
  end

  def project(db_path, env = {})
    cmd = ["env", "NAAF_CONF=/dev/null", "NAAF_DB=#{db_path}",
      "NAAF_SSHTUNNEL_ENABLED=1", "NAAF_SSHTUNNEL_USER=naaf-tunnel",
      "NAAF_SSHTUNNEL_RELAY_PORT=41222"]
    user = env.delete("USER_ARG") || "naaf-tunnel"
    env.each { |k, v| cmd << "#{k}=#{v}" }
    cmd += [script_path, user, "ssh-ed25519", "AAAA"]
    IO.popen(cmd, err: [:child, :out], &:read)
  end

  before do
    @db = reset_db!
    @path = ENV["NAAF_DB"]
  end

  it "emits restricted lines only for enabled clients with a key" do
    make_client(@db, name: "on", wg_ip: "10.8.0.2")
    @db[:clients].where(name: "on").update(ssh_pubkey: SSH_PUB)
    make_client(@db, name: "off", wg_ip: "10.8.0.3", enabled: false)
    @db[:clients].where(name: "off").update(ssh_pubkey: SSH_PUB_2)
    make_client(@db, name: "nokey", wg_ip: "10.8.0.4")

    out = project(@path)
    expect(out).to be(:include?, SSH_PUB)
    expect(out.include?(SSH_PUB_2)).to be == false
    expect(out).to be(:include?, "restrict,port-forwarding,permitopen=\"127.0.0.1:41222\"")
    expect(out).to be(:include?, "command=\"/bin/false\"")
    expect(out.lines.length).to be == 1
  end

  it "emits nothing for another user or when the flag is off" do
    make_client(@db, name: "on", wg_ip: "10.8.0.2")
    @db[:clients].where(name: "on").update(ssh_pubkey: SSH_PUB)
    expect(project(@path, "USER_ARG" => "root")).to be == ""
    expect(project(@path, "NAAF_SSHTUNNEL_ENABLED" => "0")).to be == ""
  end

  it "drops a disabled client on the next lookup" do
    make_client(@db, name: "on", wg_ip: "10.8.0.2")
    @db[:clients].where(name: "on").update(ssh_pubkey: SSH_PUB)
    expect(project(@path)).to be(:include?, SSH_PUB)
    @db[:clients].where(name: "on").update(enabled: false)
    expect(project(@path)).to be == ""
  end
end
