# frozen_string_literal: true

require "roda"
require "rack/session"
require "bcrypt"
require "rqrcode"
require "ipaddr"
require "console" # error_handler and structured logging reference Console directly
require_relative "config"
require_relative "db"
require_relative "backup"
require_relative "format"
require_relative "ipam"
require_relative "reconciler"
require_relative "config_builder"
require_relative "flow"
require_relative "warp"
require_relative "diagnostics"
require_relative "zone"
require_relative "metrics"
require_relative "renderers/svg"

module Naaf
  class App < Roda
    # Both set by bin/naaf before config.ru freezes this class. A test assigns
    # its own stand-ins the same way and never freezes.
    class << self; attr_accessor :reconciler, :metrics; end

    plugin :render, engine: "erb", views: "views", layout: "layouts/app"
    plugin :public, root: "vendor"
    # Roda's cookie defaults carry no Expires/Max-Age, which makes the session a
    # browser-session cookie that dies when the browser quits. max_age keeps the
    # login for a week; max_seconds enforces the same ceiling server-side so a
    # replayed cookie cannot outlive it.
    SESSION_SECONDS = Config.int("NAAF_SESSION_DAYS") * 24 * 60 * 60
    plugin :sessions,
      secret: Config.fetch!("NAAF_SESSION_SECRET"),
      key: Config["NAAF_SESSION_COOKIE"],
      max_seconds: SESSION_SECONDS,
      cookie_options: {max_age: SESSION_SECONDS}
    plugin :flash
    plugin :route_csrf
    plugin :halt
    plugin :h # escaping for the dashboard, which renders names off the network

    # Milliseconds. Only tunes the browser's own EventSource reconnect; once the
    # browser gives up, the htmx extension's backoff takes over and that one is
    # fixed and not settable from here.
    SSE_RETRY_MS = 3000
    plugin :error_handler do |e|
      Console.error(self, "request failed", exception: e)
      response.status = 500
      "Internal error"
    end

    def reconciler = App.reconciler

    def metrics = App.metrics

    # Before the collector's first tick there is nothing to draw, and on a box
    # with no /proc there never will be much. An empty snapshot has every key a
    # fragment touches, so no template needs a nil guard around a container.
    def snapshot = metrics&.snapshot || Metrics::Snapshot.empty

    # Short names because every dashboard fragment uses them on nearly every
    # line. Both are pure modules; neither touches the request or the database.
    def fmt = Naaf::Format

    def svg = Renderers::SVG

    # The one-shot generated private key is bound to the client it was generated
    # for: this only yields it when the requested id matches, so client A's
    # freshly-generated key can never be rendered into client B's config or QR.
    def peek_oneshot_privkey(id)
      stash = session["oneshot_privkey"]
      stash["key"] if stash.is_a?(Hash) && stash["id"] == id.to_s
    end

    # Peek, build, and only THEN consume — the one and only way to spend the
    # stash. There is deliberately no bare take_: the stash is the one and only
    # copy of a freshly generated private key (nothing persists it, and the
    # documented recovery is deleting and re-adding the client), so anything that
    # can raise between the take and a finished response destroys it for good.
    # And plenty can: ConfigBuilder#render raises ArgumentError for five wstunnel
    # misconfigurations no route-level guard can see (missing/malformed path
    # prefix, malformed SNI, out-of-range port, unrecognised TLS_VERIFY, and the
    # deliberately refused verify-with-SNI-but-no-ACME cell), all of which
    # error_handler flattens to a 500 while the session after-hook still writes
    # the emptied cookie. Consuming only on the success path makes that 500
    # harmless: the key is still there for the next download.
    #
    # `if key` and not an unconditional delete: the stash is bound to one client
    # id, and a config download for client B must not clear client A's key.
    def with_oneshot_privkey(id)
      key = peek_oneshot_privkey(id)
      result = yield key
      session.delete("oneshot_privkey") if key
      result
    end

    # Raised by the param_* validators; caught by #submit and turned into a
    # flash error + redirect so a bad form never reaches the DB or the kernel.
    class ValidationError < StandardError; end

    # The single write-path for the resource forms: run the mutation, push it to
    # the kernel via the reconciler, then redirect. A validation or uniqueness
    # failure short-circuits to a flash error with no apply — the DB write either
    # succeeded whole or never happened.
    #
    # `path` is where both outcomes land. A form on a detail page names that
    # page in `return_to` (see #back), and a block may set @redirect_to for a
    # success that has somewhere better to go, such as the row it just created.
    def submit(path)
      @redirect_to = nil
      yield
      reconciler.apply!
      request.redirect(@redirect_to || path)
    rescue ValidationError => e
      flash["error"] = e.message
      request.redirect(path)
    rescue Sequel::UniqueConstraintViolation
      flash["error"] = "That entry already exists."
      request.redirect(path)
    end

    # The menu, in order: label and the page it opens. A detail page lights its
    # parent (@nav = "clients" on /clients/5).
    NAV = [
      ["status", "/"],
      ["clients", "/clients"],
      ["sites", "/sites"],
      ["access", "/access"],
      ["routing", "/routing"],
      ["dns", "/dns"],
      ["tools", "/tools"],
      ["settings", "/settings"]
    ].freeze

    # Where a form goes back to. The same forms are posted from a list page and
    # from a client's or site's own page, so they carry a hidden return_to; it
    # is honoured only when it is one of this app's own page paths, never a
    # scheme, a host, or a protocol-relative `//`, so it cannot become an open
    # redirect.
    RETURN_TO = %r{\A/(?:[a-z-]+(?:/\d+)?)?\z}
    def back(default)
      raw = request.params["return_to"].to_s
      RETURN_TO.match?(raw) ? raw : default
    end

    # The tools page, also what the flow tester and the diagnostics answer with
    # when the request is a plain form post rather than htmx.
    def tools_page
      @nav = "tools"
      @title = "tools"
      @settings = hub_settings
      @clients = Naaf.db[:clients].order(:name).all
      @quick = [["Check a path", "#check"], ["Ping, traceroute, curl", "#reach"], ["Access rules", "/access"]]
      view("tools")
    end

    # One settings read per request, shared by the shell and the page.
    def hub_settings
      @hub_settings ||= Naaf.settings
    end

    # What the banner and the sidebar's hub box show on every page.
    def shell_hub
      s = hub_settings
      snap = snapshot
      host = presence(s[:endpoint_host]) || s[:endpoint_v4].to_s
      {
        endpoint_host: host,
        endpoint: "#{host}:#{s[:listen_port]}",
        subnet: s[:wg_subnet], server_ip: s[:server_ip],
        online: snap.wg[:online], enabled: snap.wg[:enabled],
        sites_total: snap.wg[:sites_total], sites_enabled: snap.wg[:sites_enabled],
        sites_online: snap.wg[:sites_online],
        failing: snap.app[:reconcile_failing], apply_at: snap.app[:apply_at],
        drift: snap.app[:drift]
      }
    end

    # A peer row's status word and label tone, from the handshake poll! wrote.
    # The same three-minute window the dashboard's collector uses.
    def peer_state(row, installed: true)
      return ["DISABLED", "off"] unless row[:enabled]
      return ["NO NETWORKS", "warn"] unless installed
      at = row[:last_handshake_at]
      return ["NEVER", "off"] unless at
      if Time.now - at.to_time <= Metrics::Collector::ONLINE_WITHIN
        ["ONLINE", "ok"]
      else
        ["IDLE", "warn"]
      end
    end

    def port_span(row)
      last = row[:port_end] || row[:port]
      (last == row[:port]) ? row[:port].to_s : "#{row[:port]}-#{last}"
    end

    # Admin-owned and site-owned forwarders with the owning site's name, for
    # the DNS page.
    def dns_forwarder_rows
      Naaf.db[:dns_forwarders]
        .left_join(:sites, id: :site_id)
        .select(
          Sequel[:dns_forwarders][:id],
          Sequel[:dns_forwarders][:suffix],
          Sequel[:dns_forwarders][:server],
          Sequel[:dns_forwarders][:port],
          Sequel[:dns_forwarders][:notes],
          Sequel[:dns_forwarders][:site_id],
          Sequel[:sites][:name].as(:site_name),
          Sequel[:sites][:enabled].as(:site_enabled)
        )
        .order(Sequel[:dns_forwarders][:suffix])
        .all
    end

    def param_client_id(raw)
      id = Integer(raw.to_s, exception: false)
      unless id && Naaf.db[:clients].where(id: id).count == 1
        raise ValidationError, "Select a client."
      end
      id
    end

    def param_proto(raw)
      proto = raw.to_s.downcase
      raise ValidationError, "Protocol must be tcp or udp." unless %w[tcp udp].include?(proto)
      proto
    end

    def param_port(raw)
      n = Integer(raw.to_s, exception: false)
      raise ValidationError, "Port must be between 1 and 65535." unless n && (1..65535).cover?(n)
      n
    end

    # What already owns `proto/port` ON THE BOX, or nil if nothing does.
    #
    # A port forward becomes a DNAT in `inet naaf` prerouting, and nat hook
    # prerouting runs BEFORE the routing decision — so a forward on a port the
    # host answers on rewrites packets addressed to the host itself and hands
    # them to a client, and the forward chain's `ct status dnat accept` waves
    # them through. tcp/22 takes SSH away, udp/<listen_port> stops every
    # WireGuard handshake (and the two together leave only the provider's serial
    # console), and tcp/<wstunnel port> silently kills the transport every
    # split-ws client rides while the unit stays active and the port stays open.
    #
    # Protocol-aware on purpose: udp/22 and tcp/<listen_port> steal nothing, and
    # there is no reason to refuse them. NAAF_WEB_PORT is deliberately NOT here —
    # the admin UI binds only the WireGuard IP and 127.0.0.1, so a DNAT for
    # traffic arriving on the WAN interface cannot reach it.
    def reserved_port_owner(proto, port)
      return "SSH" if proto == "tcp" && port == 22
      return "WireGuard" if proto == "udp" && port == Naaf.settings[:listen_port].to_i
      # Integer(exception: false), not Config.int: a malformed NAAF_WSTUNNEL_PORT
      # means 65-wstunnel.sh never brought a listener up, so there is nothing to
      # reserve — and a form must not 500 over it.
      if proto == "tcp" && ConfigBuilder.wstunnel? &&
          port == Integer(Config["NAAF_WSTUNNEL_PORT"].to_s, 10, exception: false)
        return "the wstunnel transport"
      end
      nil
    end

    def param_public_port(raw, proto)
      port = param_port(raw)
      owner = reserved_port_owner(proto, port)
      if owner
        raise ValidationError,
          "#{proto}/#{port} is what this box uses for #{owner}. " \
          "Forwarding it would take #{owner} away from the box — pick another public port."
      end
      port
    end

    # A single port ("22") or an inclusive range ("8000-8100"), returned as
    # [first, last]. Deliberately stricter than param_port: an anchored regex
    # rejects the "0x22"/" 22 " forms Integer() would otherwise accept.
    PORT_RANGE = /\A(\d{1,5})(?:-(\d{1,5}))?\z/
    def param_port_range(raw)
      m = PORT_RANGE.match(raw.to_s.strip)
      raise ValidationError, "Port must be a number or a range like 8000-8100." unless m
      first = Integer(m[1], 10)
      last = m[2] ? Integer(m[2], 10) : first
      unless (1..65535).cover?(first) && (1..65535).cover?(last)
        raise ValidationError, "Ports must be between 1 and 65535."
      end
      raise ValidationError, "Range start must not be after its end." if first > last
      [first, last]
    end

    # Overlapping rows would be silently merged into one nft interval, leaving the
    # UI listing two entries that no longer describe the ruleset. Reject up front
    # so what the table shows is what the kernel enforces.
    def assert_no_overlap!(client_id, proto, first, last)
      clash = Naaf.db[:exposed_ports]
        .where(client_id: client_id, proto: proto)
        .where { (port <= last) & (Sequel.function(:coalesce, :port_end, :port) >= first) }
        .first
      return unless clash
      other = (clash[:port_end] && clash[:port_end] != clash[:port]) ?
        "#{clash[:port]}-#{clash[:port_end]}" : clash[:port].to_s
      raise ValidationError, "That overlaps #{proto} #{other}, which is already exposed."
    end

    # A human-facing label: the client name. Unlike param_name it keeps case and
    # spaces, because it is a display name rather than a DNS label — but it must
    # reject control characters. Renderers::WireGuard writes the name into
    # wg0.conf as `# <name> (<hostname>)`, so an embedded newline would break out
    # of that comment and inject lines into the file the root helper feeds to
    # `wg-quick strip`.
    LABEL = /\A[^[:cntrl:]]{1,64}\z/
    def param_label(raw)
      s = raw.to_s.strip
      raise ValidationError, "Name is required." if s.empty?
      unless LABEL.match?(s)
        raise ValidationError, "Name must be at most 64 characters and contain no control characters."
      end
      s
    end

    def param_name(raw)
      name = raw.to_s.strip.downcase
      raise ValidationError, "Name is required." if name.empty?
      name
    end

    def param_ipv4(raw)
      ip = IPAddr.new(raw.to_s.strip)
      raise ValidationError, "Value must be an IPv4 address." unless ip.ipv4?
      ip.to_s
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      raise ValidationError, "Value must be an IPv4 address."
    end

    def param_ttl(raw)
      s = raw.to_s.strip
      return 60 if s.empty?
      n = Integer(s, exception: false)
      raise ValidationError, "TTL must be a non-negative integer." unless n && n >= 0
      n
    end

    # A single DNS label (RFC 1123): the client hostname becomes <hostname>.<domain>
    # in the internal zone, so it must be resolvable. Lowercased for the zone.
    HOSTNAME_LABEL = /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z/
    def param_hostname(raw)
      s = raw.to_s.strip.downcase
      raise ValidationError, "Hostname is required." if s.empty?
      unless HOSTNAME_LABEL.match?(s)
        raise ValidationError, "Hostname must be a DNS label (letters, digits, hyphens; no dots)."
      end
      s
    end

    def presence(raw)
      s = raw.to_s.strip
      s.empty? ? nil : s
    end

    # Where to land after a successful login. The value is only ever a path this
    # app wrote itself, but re-validate anyway: a leading "//" or a scheme would
    # turn the post-login redirect into an open redirect.
    def safe_return_to
      path = session.delete("return_to").to_s
      (path.start_with?("/") && !path.start_with?("//")) ? path : "/"
    end

    # A split-tunnel route. IPAddr masks the address to its network, so
    # "10.99.5.3/16" normalizes to "10.99.0.0/16" — the canonical AllowedIPs form.
    def param_cidr(raw)
      s = raw.to_s.strip
      raise ValidationError, "Route must be in CIDR form, e.g. 192.168.0.0/24." unless s.include?("/")
      ip = IPAddr.new(s)
      raise ValidationError, "Route must be an IPv4 CIDR." unless ip.ipv4?
      "#{ip}/#{ip.prefix}"
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      raise ValidationError, "Route must be a valid CIDR, e.g. 192.168.0.0/24."
    end

    # WireGuard keys are 32 bytes, base64 with the last digit restricted to
    # the 2 leftover bits. The same shape as a client pubkey / PSK.
    WG_KEY = /\A[A-Za-z0-9+\/]{42}[AEIMQUYcgkosw048]=\z/
    def param_wg_key(raw, label: "Public key")
      s = raw.to_s.strip
      raise ValidationError, "#{label} is required." if s.empty?
      unless WG_KEY.match?(s)
        raise ValidationError, "#{label} must be a WireGuard key (44-character base64)."
      end
      s
    end

    # OpenSSH public keys only: type, base64 blob, optional comment. Options
    # prefixes (`command=`, `restrict`) are refused — AuthorizedKeysCommand
    # adds the restrictions itself. Blank means revoke.
    SSH_PUBKEY = /\A(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ([A-Za-z0-9+\/]+=*)(?: [^\r\n]*)?\z/
    def param_ssh_pubkey(raw)
      s = raw.to_s.strip
      return nil if s.empty?
      raise ValidationError, "SSH public key must be a single line." if s.include?("\n")
      m = SSH_PUBKEY.match(s)
      raise ValidationError, "SSH public key must be an OpenSSH public key (ssh-ed25519, ssh-rsa, or ecdsa-sha2-nistp*)." unless m
      "#{m[1]} #{m[2]}"
    end

    def optional_wg_key(raw, label: "Preshared key")
      s = raw.to_s.strip
      return nil if s.empty?
      param_wg_key(s, label: label)
    end

    def param_keepalive(raw)
      return 25 if raw.to_s.strip.empty?
      n = Integer(raw.to_s, exception: false)
      unless n && (1..65535).cover?(n)
        raise ValidationError, "Keepalive must be between 1 and 65535 seconds."
      end
      n
    end

    def param_bool(raw)
      %w[1 true on yes].include?(raw.to_s.strip.downcase)
    end

    # Hostname or IPv4 plus a port. IPv6 is refused: site AllowedIPs and the
    # nftables path are IPv4 in v1, and a v6 literal's colons fight host:port.
    def param_site_endpoint(host_raw, port_raw)
      host = host_raw.to_s.strip
      raise ValidationError, "Endpoint host is required." if host.empty?
      if host.include?(":")
        raise ValidationError, "Endpoint host must be a hostname or IPv4 address."
      end
      begin
        ip = IPAddr.new(host)
        raise ValidationError, "Endpoint host must be an IPv4 address or hostname." unless ip.ipv4?
        host = ip.to_s
      rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
        unless HOSTNAME.match?(host.downcase)
          raise ValidationError, "Endpoint host must be a valid hostname."
        end
        host = host.downcase
      end
      "#{host}:#{param_port(port_raw)}"
    end

    def param_site_address(raw)
      s = raw.to_s.strip
      return nil if s.empty?
      ip = param_ipv4(s)
      if IPAM.parse_v4(Naaf.settings[:wg_subnet])&.include?(IPAddr.new(ip))
        raise ValidationError, "Site address must not be inside the VPN subnet."
      end
      if Naaf.db[:exits].where(address: ip).count > 0
        raise ValidationError, "That address is already used by the internet exit."
      end
      ip
    end

    # Site CIDRs are IPv4, never a default route, never overlapping the VPN
    # subnet or another site, and must not contain the remote endpoint (that
    # would route the handshake into the tunnel).
    def param_site_cidr(raw, endpoint:, except_id: nil)
      cidr = param_cidr(raw)
      ip = IPAM.parse_v4(cidr)
      raise ValidationError, "Site networks must be IPv4 CIDRs." unless ip
      if ip.prefix.zero?
        raise ValidationError, "A default route cannot be a site network — it would steal WAN egress."
      end
      if IPAM.overlap?(cidr, Naaf.settings[:wg_subnet])
        raise ValidationError, "Site network #{cidr} overlaps the VPN subnet."
      end
      ep_host = endpoint.to_s.split(":", 2).first
      ep = IPAM.parse_v4(ep_host)
      if ep && ip.include?(ep)
        raise ValidationError,
          "Site network #{cidr} contains the remote endpoint, so the handshake would route into the tunnel."
      end
      # This box's own public address, when we know it. The helper also
      # refuses a dest that covers the live default gateway or a non-wg
      # local IP — the form cannot see those.
      hub = IPAM.parse_v4(Naaf.settings[:endpoint_v4])
      if hub && ip.include?(hub)
        raise ValidationError,
          "Site network #{cidr} contains this box's endpoint address, which would steal WAN reachability."
      end
      exit_addr = Naaf.db[:exits].get(:address)
      if exit_addr && ip.include?(IPAddr.new(exit_addr))
        raise ValidationError,
          "Site network #{cidr} contains the internet exit address #{exit_addr}."
      end
      clash = Naaf.db[:site_networks].all.find { |row|
        next if except_id && row[:id] == except_id
        IPAM.overlap?(cidr, row[:cidr])
      }
      if clash
        raise ValidationError, "Site network #{cidr} overlaps #{clash[:cidr]}, which is already routed to a site."
      end
      cidr
    end

    def assert_unused_pubkey!(key, except_site_id: nil, except_exit_id: nil)
      if key == Naaf.settings[:server_pubkey]
        raise ValidationError,
          "That public key is this box's own server key — the remote must have a different identity."
      end
      if Naaf.db[:clients].where(pubkey: key).count > 0
        raise ValidationError, "That public key already belongs to a client."
      end
      q = Naaf.db[:sites].where(pubkey: key)
      q = q.exclude(id: except_site_id) if except_site_id
      if q.count > 0
        raise ValidationError, "That public key already belongs to a site."
      end
      eq = Naaf.db[:exits].where(pubkey: key)
      eq = eq.exclude(id: except_exit_id) if except_exit_id
      if eq.count > 0
        raise ValidationError, "That public key already belongs to the internet exit."
      end
    end

    def param_exit_address(raw)
      s = raw.to_s.strip
      raise ValidationError, "Address is required." if s.empty?
      if s.include?("/")
        raise ValidationError, "Exit address must be an IPv4 host, not a CIDR."
      end
      ip = param_ipv4(s)
      if IPAM.parse_v4(Naaf.settings[:wg_subnet])&.include?(IPAddr.new(ip))
        raise ValidationError, "Exit address must not be inside the VPN subnet."
      end
      if Naaf.db[:sites].where(address: ip).count > 0
        raise ValidationError, "Exit address #{ip} is already a site address."
      end
      addr = IPAddr.new(ip)
      clash = Naaf.db[:site_networks].all.find { |row|
        IPAM.parse_v4(row[:cidr])&.include?(addr)
      }
      if clash
        raise ValidationError, "Exit address #{ip} sits inside site network #{clash[:cidr]}."
      end
      hub = IPAM.parse_v4(Naaf.settings[:endpoint_v4])
      if hub && hub.to_s == ip
        raise ValidationError, "Exit address must not be this box's endpoint address."
      end
      ip
    end

    def param_exit_mtu(raw)
      s = raw.to_s.strip
      return 1280 if s.empty?
      param_mtu(s)
    end

    def assert_exit_slot_free!
      return if Naaf.db[:exits].count.zero?
      raise ValidationError, "An internet exit already exists. Disable, replace, or delete it."
    end

    # An exit endpoint inside wg_subnet is a VPN client carrying the exit:
    # wg-exit's own UDP rides wg0 to it (tunnel-in-tunnel). Returns that
    # address, or nil for a public endpoint or a hostname.
    def exit_vpn_host(endpoint)
      ip = IPAM.parse_v4(endpoint.to_s.split(":", 2).first) or return
      IPAM.parse_v4(Naaf.settings[:wg_subnet])&.include?(ip) ? ip.to_s : nil
    end

    # The exit row a client carries, if any. Such a client cannot quietly go
    # away: every full-tunnel client's internet goes with it, and IPAM would
    # hand its address to a machine the exit then dials.
    def exit_carried_by(client)
      Naaf.db[:exits].all.find { |row| exit_vpn_host(row[:endpoint]) == client[:wg_ip] }
    end

    # IPv4 + UDP + WireGuard header around the inner tunnel's packets on wg0.
    WG_V4_OVERHEAD = 60

    # A tunnel-in-tunnel exit must dial a peer wg0 actually has, and its MTU
    # must fit inside wg0's once the outer header is paid. A public endpoint
    # passes untouched.
    def assert_exit_endpoint!(endpoint, mtu)
      host = exit_vpn_host(endpoint) or return
      s = Naaf.settings
      if host == s[:server_ip]
        raise ValidationError,
          "Exit endpoint #{host} is this box's own VPN address — the exit would dial itself."
      end
      if Naaf.db[:clients].where(wg_ip: host, enabled: true).empty?
        raise ValidationError,
          "Exit endpoint #{host} is inside the VPN subnet, but no enabled client has that address."
      end
      max = s[:mtu].to_i - WG_V4_OVERHEAD
      if mtu.to_i > max
        raise ValidationError,
          "Reached through the VPN, the exit MTU can be at most #{max} " \
          "(wg0's #{s[:mtu]} minus #{WG_V4_OVERHEAD} for the outer WireGuard header)."
      end
    end

    def exit_attrs(params, except_exit_id: nil)
      pubkey = param_wg_key(params["pubkey"])
      assert_unused_pubkey!(pubkey, except_exit_id: except_exit_id)
      endpoint = param_site_endpoint(params["endpoint_host"], params["endpoint_port"])
      mtu = param_exit_mtu(params["mtu"])
      assert_exit_endpoint!(endpoint, mtu)
      {
        name: param_label(params["name"]),
        pubkey: pubkey,
        psk: optional_wg_key(params["psk"]),
        endpoint: endpoint,
        keepalive: param_keepalive(params["keepalive"]),
        address: param_exit_address(params["address"]),
        mtu: mtu,
        notes: presence(params["notes"])
      }
    end

    # Shared by add and edit so a new field cannot land on only one form.
    def site_attrs(params, except_site_id: nil)
      endpoint = param_site_endpoint(params["endpoint_host"], params["endpoint_port"])
      pubkey = param_wg_key(params["pubkey"])
      assert_unused_pubkey!(pubkey, except_site_id: except_site_id)
      {
        name: param_label(params["name"]),
        pubkey: pubkey,
        psk: optional_wg_key(params["psk"]),
        endpoint: endpoint,
        keepalive: param_keepalive(params["keepalive"]),
        address: param_site_address(params["address"]),
        masquerade: param_bool(params["masquerade"]),
        notes: presence(params["notes"])
      }
    end

    # A client selector that may be left blank to mean "global" (client_id NULL).
    def optional_client(raw)
      return nil if raw.to_s.strip.empty?
      param_client_id(raw)
    end

    # Optional IPv6 literal (settings endpoint_v6). Blank clears it.
    def param_ipv6(raw)
      s = raw.to_s.strip
      return nil if s.empty?
      ip = IPAddr.new(s)
      raise ValidationError, "Must be an IPv6 address." unless ip.ipv6?
      ip.to_s
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      raise ValidationError, "Must be an IPv6 address."
    end

    # Optional endpoint hostname (settings endpoint_host). Blank reverts to raw-IP.
    HOSTNAME = /\A(?=.{1,253}\z)[a-z0-9](-*[a-z0-9])*(\.[a-z0-9](-*[a-z0-9])*)*\z/
    def param_host(raw)
      s = raw.to_s.strip.downcase
      return nil if s.empty?
      raise ValidationError, "Endpoint host must be a valid hostname." unless HOSTNAME.match?(s)
      s
    end

    def param_dns_suffix(raw)
      s = raw.to_s.strip.downcase.chomp(".").delete_prefix("*.")
      raise ValidationError, "Domain is required." if s.empty?
      raise ValidationError, "Domain must be a DNS name like example.com." unless HOSTNAME.match?(s)
      unless s.count(".") >= 1
        raise ValidationError, "Use at least two labels (example.com), not a bare top-level domain."
      end
      domain = Naaf.settings[:dns_domain]
      if s == domain || s.end_with?(".#{domain}")
        raise ValidationError,
          "#{s} is inside the internal zone (#{domain}), which this resolver already answers."
      end
      s
    end

    def param_dns_server(host_raw, port_raw)
      ip = param_ipv4(host_raw)
      port = port_raw.to_s.strip.empty? ? 53 : param_port(port_raw)
      raise ValidationError, "0.0.0.0 is not a resolver address." if ip == "0.0.0.0"
      if (ip == Naaf.settings[:server_ip] || ip == "127.0.0.1") && port == Config.int("NAAF_DNS_PORT")
        raise ValidationError,
          "That is this resolver's own address — the query would loop back to itself."
      end
      [ip, port]
    end

    # Uniqueness is global — two rows for one suffix make resolution ambiguous —
    # so the exclusions are applied in Ruby, not in SQL. `exclude(site_id: 5)`
    # renders `site_id != 5`, which is NULL and therefore false for exactly the
    # rows whose site_id IS NULL, so a clashing GLOBAL rule would be invisible
    # here and would surface one layer down as submit's generic "That entry
    # already exists." instead of naming its owner.
    def assert_suffix_free!(suffix, except_id: nil, except_site_id: nil)
      clash = Naaf.db[:dns_forwarders].where(suffix: suffix).first
      return unless clash
      return if except_id && clash[:id] == except_id
      return if except_site_id && clash[:site_id] == except_site_id
      owner = if clash[:site_id]
        "site #{Naaf.db[:sites][id: clash[:site_id]][:name]}"
      else
        "a global rule"
      end
      raise ValidationError, "#{suffix} is already forwarded to #{clash[:server]} by #{owner}."
    end

    # A site's resolver must sit inside one of THAT site's networks. Those are
    # the only CIDRs Renderers::Routes.desired installs a proto-158 route for, so
    # a resolver outside them is configured-but-unreachable — which shows up as
    # an unexplained query timeout rather than as anything a log would name.
    def assert_resolver_in_site_networks!(site_id, ip)
      nets = Naaf.db[:site_networks].where(site_id: site_id).select_map(:cidr)
      if nets.empty?
        raise ValidationError, "Add a site network before setting a DNS server."
      end
      addr = IPAM.parse_v4(ip)
      return if addr && nets.any? { |c| IPAM.parse_v4(c)&.include?(addr) }
      raise ValidationError,
        "#{ip} is outside this site's networks (#{nets.join(", ")}), so the hub has no route to it."
    end

    # The site half of conditional forwarding. Every refusal below is raised
    # before the first write, and the caller runs this inside a transaction, so a
    # rejected save leaves no half-configured site behind.
    #
    # A form that carries neither field reads as "leave this alone". Treating an
    # absent key as an empty one would make an unrelated POST to /sites/:id
    # refuse with a message about domains it never mentioned.
    def apply_site_dns!(site_id, params)
      return unless params.key?("dns_server") || params.key?("dns_domains")
      server_raw = params["dns_server"].to_s.strip
      raw_lines = params["dns_domains"].to_s.split(/\r?\n/).map(&:strip).reject(&:empty?)
      existing = Naaf.db[:dns_forwarders].where(site_id: site_id)
      known = existing.select_map(:suffix)

      if server_raw.empty?
        # server and port are denormalized onto every forwarder row, so there is
        # nowhere to keep a resolver once its last domain is gone. Refuse rather
        # than delete rows the admin did not name.
        if known.any? || raw_lines.any?
          raise ValidationError,
            "Remove this site's forwarded domains before clearing its DNS server."
        end
        return
      end

      ip, port = param_dns_server(server_raw, params["dns_port"])
      assert_resolver_in_site_networks!(site_id, ip)
      suffixes = raw_lines.map { |line| param_dns_suffix(line) }.uniq
      suffixes.each { |suffix| assert_suffix_free!(suffix, except_site_id: site_id) }
      # Same denormalization, from the other end: a resolver with no suffix has
      # no row to live on and would vanish on save without a word.
      if suffixes.empty? && known.empty?
        raise ValidationError, "Add at least one domain for this resolver to answer."
      end

      existing.update(server: ip, port: port)
      (suffixes - known).each do |suffix|
        Naaf.db[:dns_forwarders].insert(site_id: site_id, suffix: suffix, server: ip, port: port)
      end
    end

    # The compensating rule for the one above: removing a network can strand a
    # resolver just as surely as pointing at the wrong address ever could.
    def assert_network_not_last_resolver_path!(site_id, nid)
      net = Naaf.db[:site_networks].where(id: nid, site_id: site_id).first
      return unless net
      cidr = IPAM.parse_v4(net[:cidr])
      return unless cidr
      remaining = Naaf.db[:site_networks].where(site_id: site_id).exclude(id: nid).select_map(:cidr)
      Naaf.db[:dns_forwarders].where(site_id: site_id).each do |row|
        addr = IPAM.parse_v4(row[:server])
        next unless addr && cidr.include?(addr)
        next if remaining.any? { |c| IPAM.parse_v4(c)&.include?(addr) }
        raise ValidationError,
          "Clear this site's DNS server first — #{row[:server]} is only reachable via #{net[:cidr]}."
      end
    end

    FLOW_PROTOS = %w[tcp udp icmp].freeze

    # param_ipv4's message is written for a form field that names itself; here
    # two addresses share a page, so say which one.
    def param_flow_addr(raw, label)
      param_ipv4(raw)
    rescue ValidationError
      raise ValidationError, "#{label} must be an IPv4 address."
    end

    def flow_args(params)
      proto = params["proto"].to_s.downcase
      unless FLOW_PROTOS.include?(proto)
        raise ValidationError, "Protocol must be tcp, udp or icmp."
      end
      {
        src: param_flow_addr(params["src"], "Source"),
        dst: param_flow_addr(params["dst"], "Destination"),
        proto: proto,
        dport: (proto == "icmp") ? nil : param_port(params["dport"])
      }
    end

    DIAG_TOOLS = %w[ping traceroute curl].freeze
    DIAG_SCHEMES = %w[tcp http https].freeze
    DIAG_PORTS = {"tcp" => 443, "http" => 80, "https" => 443}.freeze
    # Must start with a slash, and admits nothing with a space, a control
    # character or a leading dash in it.
    DIAG_PATH = %r{\A/[A-Za-z0-9._~\-/%?&=:@+]{0,512}\z}
    METADATA_RANGE = "169.254.0.0/16"

    # Same doctrine as ConfigBuilder's WS_SAFE_* classes: an anchored whitelist
    # where the FIRST character matters as much as the rest. HOSTNAME starts
    # [a-z0-9], so a host of "-o/tmp/x" can never reach the child as an argv
    # flag, and there is nothing left to escape around. Dotted quads match it
    # too, which is why there is no separate address branch.
    def param_diag_host(raw)
      host = raw.to_s.strip.downcase
      raise ValidationError, "Host is required." if host.empty?
      unless HOSTNAME.match?(host)
        raise ValidationError, "Host must be a hostname or an IPv4 address."
      end
      host
    end

    def param_diag_curl(params)
      host = param_diag_host(params["host"])
      scheme = params["scheme"].to_s.downcase
      unless DIAG_SCHEMES.include?(scheme)
        raise ValidationError, "Scheme must be tcp, http or https."
      end
      raw_port = params["port"].to_s.strip
      port = raw_port.empty? ? DIAG_PORTS.fetch(scheme) : param_port(raw_port)
      path = params["path"].to_s.strip
      path = "/" if path.empty?
      unless DIAG_PATH.match?(path)
        raise ValidationError, "Path must start with / and hold no spaces."
      end
      # A GET of 169.254.169.254 is how a cloud instance's credentials leave it.
      # ping and traceroute cannot carry a response body, so they are not
      # refused; curl can, so it is.
      addr = IPAM.parse_v4(host)
      if addr && IPAM.parse_v4(METADATA_RANGE).include?(addr)
        raise ValidationError,
          "#{METADATA_RANGE} is the cloud metadata range and is refused here."
      end
      {host: host, port: port, scheme: scheme, path: path,
       insecure: param_bool(params["insecure"])}
    end

    def run_diagnostic(tool, params)
      case tool
      when "ping"
        Diagnostics.run(:ping, Diagnostics.ping_argv(param_diag_host(params["host"])))
      when "traceroute"
        Diagnostics.run(:traceroute,
          Diagnostics.traceroute_argv(param_diag_host(params["host"])))
      else
        opts = param_diag_curl(params)
        url = Diagnostics.curl_url(**opts.slice(:host, :port, :scheme, :path))
        Diagnostics.run(:curl,
          Diagnostics.curl_argv(url, scheme: opts[:scheme], insecure: opts[:insecure]))
      end
    end

    def param_mtu(raw)
      n = Integer(raw.to_s, exception: false)
      raise ValidationError, "MTU must be between 1280 and 1500." unless n && (1280..1500).cover?(n)
      n
    end

    def param_iface(raw)
      s = raw.to_s.strip
      raise ValidationError, "Interface name is required." if s.empty?
      raise ValidationError, "Invalid interface name." unless /\A[a-z0-9._-]{1,15}\z/i.match?(s)
      s
    end

    # wg-quick(8) derives the interface name from the .conf basename and refuses
    # anything outside [a-zA-Z0-9_=+.-]{1,15}\.conf — it exits before reading a
    # line of the file. `<hostname>-<flavor>.conf` blows that on the first long
    # name, and `laptop-split-nodns` (18) already did. Short suffixes plus a
    # truncated hostname keep every flavor inside the limit; the suffix is the
    # part that must survive, since it is what tells two downloads apart.
    FLAVOR_SUFFIX = {
      "split" => "split",
      "split-nodns" => "nodns",
      "full" => "full",
      "split-ws" => "ws",
      "split-ws-nodns" => "wsnd",
      "split-ssh" => "ssh",
      "split-ssh-nodns" => "sshnd"
    }.freeze
    FILENAME_STEM_MAX = 15
    def config_filename(hostname, flavor)
      suffix = FLAVOR_SUFFIX.fetch(flavor, flavor)
      # param_hostname already confines the hostname to [a-z0-9-], every
      # character of which wg-quick accepts, so truncation is the only work left.
      host = hostname.to_s[0, FILENAME_STEM_MAX - suffix.length - 1]
      "#{host}-#{suffix}.conf"
    end

    route do |r|
      r.public # vendored css/js halt here, so they stay cacheable

      # Every app response is private to one admin, and the config/QR routes
      # render a client private key. None of it may sit in a cache — browser,
      # proxy, or the reverse-proxy-shaped one Falcon ships with.
      response["Cache-Control"] = "no-store"

      r.on "login" do
        r.get do
          # The auth gate below never sees /login, so without this a logged-in
          # admin returning here (restored tab, back button, bookmark) gets a
          # login form with the nav bar rendered behind it.
          r.redirect "/" if session["admin"]
          view("login")
        end
        r.post do
          check_csrf!
          hash = Naaf.settings[:admin_pw_hash]
          if hash && BCrypt::Password.new(hash) == r.params["password"].to_s
            session["admin"] = true
            r.redirect safe_return_to
          end
          flash["error"] = "Invalid password"
          r.redirect "/login"
        end
      end

      unless session["admin"]
        # EventSource follows a 302, gets 200 text/html back, and fails the
        # connection with no retry of its own — so an expired session would turn
        # the dashboard into a page that silently stops updating while the
        # extension's backoff hammers /events forever. A 401 says what actually
        # happened; the canary element at the foot of views/dashboard.erb is
        # what actually bounces the tab, via the HX-Redirect below.
        r.halt(401, "Unauthorized") if r.path == "/events"

        # htmx follows a redirect transparently and would swap the whole login
        # PAGE into whichever panel asked. HX-Redirect navigates the tab instead.
        if r.env["HTTP_HX_REQUEST"]
          response["HX-Redirect"] = "/login"
          r.halt(204, "")
        end

        # Only remember page navigations. A browser fetches /favicon.ico on its
        # own, and that request lands here too — recording it would send the
        # admin to a 404 after logging in instead of the page they asked for.
        session["return_to"] = r.path if r.get? && r.env["HTTP_ACCEPT"].to_s.include?("text/html")
        r.redirect "/login"
      end

      # After the auth gate, not before it: a POST from a page whose session has
      # since lapsed would otherwise fail the CSRF check first and surface as a
      # bare 500 instead of sending the admin back to the login form.
      check_csrf! unless r.get?

      r.root do
        @nav = "status"
        @title = "status"
        @snapshot = snapshot
        @quick = [["Add client", "/clients#add-client"], ["Check a path", "/access#check"], ["Open tools", "/tools"]]
        view("dashboard")
      end

      # The same fragments the SSE stream pushes, as plain GETs. They are what
      # the page polls when NAAF_METRICS_SSE=0, and they are how every panel is
      # tested without a reactor. Read-only, so no CSRF work and no forms.
      r.on "metrics" do
        r.get String do |name|
          # A whitelist, not a convenience: interpolating an arbitrary segment
          # into a template path is a directory traversal.
          r.halt(404) unless Metrics::FRAGMENTS.include?(name)
          render("metrics/#{name}", locals: {s: snapshot})
        end
      end

      # One long-lived response per open dashboard tab.
      #
      # A Rack 3 *callable* body, deliberately NOT Roda's :streaming plugin. An
      # each-able body is pulled through an Enumerator fiber the scheduler does
      # not own: Async::Task.current does not exist inside it, a client
      # disconnect raises nothing, and the block's ensure never runs — so every
      # closed tab would leak. protocol-rack runs a callable body under
      # Fiber.schedule instead, as a real task where stream.write raises EPIPE
      # when the browser goes away.
      #
      # Set Content-Type and nothing else. protocol-rack turns a Content-Length
      # into a hard transport length and raises on the first chunk past it, and
      # strips Transfer-Encoding as a hop header — chunking is added for us.
      r.get "events" do
        response["Content-Type"] = "text/event-stream"
        hub = metrics.hub
        seen = 0
        body = proc do |stream|
          stream.write(Metrics::SSE.retry_after(SSE_RETRY_MS))
          loop do
            result = hub.wait(seen) or break # nil once the hub has closed
            seen, snap = result
            Metrics::LIVE_FRAGMENTS.each do |name|
              # One panel that raises must not end the stream. The response has
              # already been returned, so error_handler cannot see this; the
              # browser would just see a cleanly finished response and reconnect
              # every SSE_RETRY_MS forever, logging a backtrace each time.
              html = begin
                render("metrics/#{name}", locals: {s: snap})
              rescue => e
                Console.error(self, "dashboard fragment failed", fragment: name, exception: e)
                next
              end
              stream.write(Metrics::SSE.frame(html, event: name))
            end
          end
        rescue SystemCallError, IOError, Protocol::HTTP::Body::Writable::Closed
          # The tab went away: EPIPE or ECONNRESET locally, ETIMEDOUT or
          # EHOSTUNREACH when a VPN peer vanishes mid-stream, and Closed when
          # the body was shut from the other side. All normal termination — and
          # a failed write is the only way the server learns the peer is gone.
        ensure
          stream.close
        end
        # finish_with_body, not a bare rack array: it keeps Cache-Control:
        # no-store and still runs the session and flash after-hooks.
        throw :halt, response.finish_with_body(body)
      end

      r.on "clients" do
        # r.get true, not r.root: inside this block the remaining path is "",
        # and r.root wants "/". A bare `r.get` would be worse still — with no
        # argument it matches ANY get and would swallow /clients/5/config/split
        # and /clients/5/qr/split before they ever reached their handlers.
        r.get true do
          @nav = "clients"
          @title = "clients"
          @clients = Naaf.db[:clients].order(:wg_ip).all
          @settings = hub_settings
          @exposed_count = Naaf.db[:exposed_ports].group_and_count(:client_id).as_hash(:client_id, :count)
          @forward_count = Naaf.db[:port_forwards].group_and_count(:client_id).as_hash(:client_id, :count)
          # Enabled is the operator's intent; ready is whether 65-wstunnel has
          # actually run. In the gap the ws downloads are offered but every
          # config they would produce dials a path the server rejects, so the
          # page says so rather than leaving the admin to discover it on a client.
          @wstunnel_unprovisioned = ConfigBuilder.wstunnel? && !ConfigBuilder.wstunnel_ready?
          @quick = [["Add client", "#add-client"]] +
            @clients.first(5).map { |c| [c[:name], "/clients/#{c[:id]}"] }
          view("clients")
        end

        r.post true do
          hostname = param_hostname(r.params["hostname"])
          keys = reconciler.helper.genkeys
          supplied = r.params["pubkey"].to_s.strip
          pubkey = supplied.empty? ? keys[:public_key] : supplied
          assert_unused_pubkey!(pubkey)

          id = Naaf.db[:clients].insert(
            name: param_label(r.params["name"]),
            hostname: hostname,
            wg_ip: IPAM.allocate(Naaf.db),
            pubkey: pubkey,
            psk: keys[:preshared_key],
            created_at: Time.now
          )
          reconciler.apply!
          # Private key is shown ONCE, bound to this client id, never persisted.
          if supplied.empty?
            session["oneshot_privkey"] = {"id" => id.to_s, "key" => keys[:private_key]}
          end
          # Straight to the new client's page: its config box is the next step.
          r.redirect "/clients/#{id}"
        rescue ValidationError => e
          flash["error"] = e.message
          r.redirect "/clients"
        rescue Sequel::UniqueConstraintViolation
          flash["error"] = "That name or hostname is already taken."
          r.redirect "/clients"
        end

        r.on Integer do |id|
          client = Naaf.db[:clients][id: id] || r.halt(404)

          # Everything that belongs to one client, on one page: its config, the
          # services other clients may reach, its port forwards, its own split
          # routes, and the path checker started from its address.
          r.get true do
            @nav = "clients"
            @title = client[:name]
            @client = client
            @settings = hub_settings
            @flavors = ConfigBuilder.available_flavors
            @wstunnel_unprovisioned = ConfigBuilder.wstunnel? && !ConfigBuilder.wstunnel_ready?
            @sshtunnel = ConfigBuilder.sshtunnel?
            @sshtunnel_relay_port = ConfigBuilder.sshtunnel? ? ConfigBuilder.sshtunnel_relay_port : nil
            @sshtunnel_user = Config["NAAF_SSHTUNNEL_USER"]
            @sshtunnel_host = (@settings[:endpoint_host] || @settings[:endpoint_v4]).to_s
            @key_waiting = !peek_oneshot_privkey(id).nil?
            @exposed = Naaf.db[:exposed_ports].where(client_id: id).order(:proto, :port).all
            @forwards = Naaf.db[:port_forwards].where(client_id: id).order(:public_port).all
            @routes = Naaf.db[:extra_routes].where(client_id: id).order(:cidr).all
            # What the split configs route, for the "why these routes" line. The
            # audit inside allowed_ips may refuse (a route covering the
            # endpoint); the page still renders and says so.
            begin
              @split_routes = ConfigBuilder.new(Naaf.db, client).allowed_ips("split")
            rescue ArgumentError
              @split_routes = nil
            end
            @peer = snapshot.peers.find { |p| p[:kind] == :client && p[:id] == id }
            @exit_carrier = exit_carried_by(client)
            @quick = [
              ["Download config", "#config"],
              ["SSH tunnel key", "#ssh-key"],
              ["Expose a service", "#services"],
              ["Forward a port", "#forwards"],
              ["Check a path", "#check"],
              ["All clients", "/clients"]
            ]
            view("client")
          end

          r.post("ssh-key") do
            key = param_ssh_pubkey(r.params["ssh_pubkey"])
            Naaf.db[:clients].where(id: id).update(ssh_pubkey: key)
            flash["notice"] = key ? "SSH public key saved." : "SSH public key revoked."
            r.redirect "/clients/#{id}"
          rescue ValidationError => e
            flash["error"] = e.message
            r.redirect "/clients/#{id}"
          rescue Sequel::UniqueConstraintViolation
            flash["error"] = "That SSH public key is already assigned to another client."
            r.redirect "/clients/#{id}"
          end

          r.post("delete") do
            if exit_carried_by(client)
              flash["error"] = "#{client[:wg_ip]} carries the internet exit. Repoint or delete the exit first."
              r.redirect "/clients/#{id}"
            end
            Naaf.db[:clients].where(id: id).delete
            reconciler.apply!
            flash["notice"] = "Deleted #{client[:name]}."
            r.redirect "/clients"
          end

          r.post("toggle") do
            if client[:enabled] && exit_carried_by(client)&.fetch(:enabled)
              flash["error"] = "#{client[:wg_ip]} carries the internet exit. Disable the exit first."
              r.redirect back("/clients/#{id}")
            end
            Naaf.db[:clients].where(id: id).update(enabled: !client[:enabled])
            reconciler.apply!
            r.redirect back("/clients/#{id}")
          end

          r.get "config", String do |flavor|
            # Turns .../config/bogus from a 500 (render raises ArgumentError,
            # which error_handler flattens to "Internal error") into the 404 an
            # unknown path always should have been. It is NOT what protects the
            # one-shot key — it cannot be, since it says nothing about whether
            # the wstunnel half of the config is renderable. with_oneshot_privkey
            # is what protects the key, by consuming it only on success.
            r.halt(404) unless ConfigBuilder.available?(flavor)
            with_oneshot_privkey(id) do |pk|
              # Everything that could raise happens inside the block, headers
              # included: the stash is spent only once a complete, deliverable
              # response has been built.
              conf = ConfigBuilder.new(Naaf.db, client).render(flavor, private_key: pk)
              response["Content-Type"] = "text/plain"
              response["Content-Disposition"] =
                "attachment; filename=\"#{config_filename(client[:hostname], flavor)}\""
              conf
            end
          end

          r.get "qr", String do |flavor|
            # No QR for a tunneled flavor, enabled or not. wireguard-apple's
            # parser allows only privatekey/listenport/address/dns/mtu in
            # [Interface] and throws interfaceHasUnrecognizedKey for anything
            # else, as does wireguard-android; a ws or ssh config carries
            # PreUp, so every phone rejects the scan. wg-quick(8) only.
            r.halt(404) if ConfigBuilder::TUNNEL_FLAVORS.include?(flavor)
            r.halt(404) unless ConfigBuilder.available?(flavor)
            conf = ConfigBuilder.new(Naaf.db, client)
              .render(flavor, private_key: peek_oneshot_privkey(id))
            response["Content-Type"] = "image/svg+xml"
            RQRCode::QRCode.new(conf, level: :l).as_svg(use_path: true, viewbox: true)
          end
        end
      end

      # Who can reach what: services one client offers the others, ports the
      # internet reaches through the hub, and the path checker that answers for
      # both.
      r.get "access" do
        @nav = "access"
        @title = "access"
        @settings = hub_settings
        @clients = Naaf.db[:clients].order(:name).all
        by_id = @clients.to_h { |c| [c[:id], c] }
        @exposed = Naaf.db[:exposed_ports].order(:proto, :port).all
        @orphans = @exposed.reject { |row| by_id.key?(row[:client_id]) }
        @exposed -= @orphans
        @forwards = Naaf.db[:port_forwards].order(:public_port).all
        @by_id = by_id
        @quick = [
          ["Check a path", "#check"],
          ["Expose a service", "#expose"],
          ["Forward a port", "#forward"]
        ]
        view("access")
      end

      r.on "exposed-ports" do
        r.get(true) { r.redirect "/access" }

        r.post true do
          submit(back("/access")) do
            client_id = param_client_id(r.params["client_id"])
            proto = param_proto(r.params["proto"])
            first, last = param_port_range(r.params["port"])
            assert_no_overlap!(client_id, proto, first, last)
            Naaf.db[:exposed_ports].insert(
              client_id: client_id,
              proto: proto,
              port: first,
              port_end: last,
              description: presence(r.params["description"])
            )
          end
        end

        r.on Integer do |id|
          r.post "delete" do
            submit(back("/access")) { Naaf.db[:exposed_ports].where(id: id).delete }
          end
        end
      end

      r.on "port-forwards" do
        r.get(true) { r.redirect "/access" }

        r.post true do
          submit(back("/access")) do
            # proto first and in a local: the public port's reservation check is
            # protocol-aware, so it needs the validated protocol in hand.
            proto = param_proto(r.params["proto"])
            Naaf.db[:port_forwards].insert(
              client_id: param_client_id(r.params["client_id"]),
              proto: proto,
              public_port: param_public_port(r.params["public_port"], proto),
              target_port: param_port(r.params["target_port"])
            )
          end
        end

        r.on Integer do |id|
          r.post "toggle" do
            submit(back("/access")) do
              row = Naaf.db[:port_forwards][id: id] || r.halt(404)
              # Re-check on the way ON, not just at insert: a row predating this
              # check (or written straight into SQLite) reaches the kernel the
              # moment someone enables it. Disabling is always allowed.
              unless row[:enabled]
                owner = reserved_port_owner(row[:proto], row[:public_port])
                if owner
                  raise ValidationError,
                    "#{row[:proto]}/#{row[:public_port]} is what this box uses for #{owner}. " \
                    "Delete this forward rather than enabling it."
                end
              end
              Naaf.db[:port_forwards].where(id: id).update(enabled: !row[:enabled])
            end
          end

          r.post "delete" do
            submit(back("/access")) { Naaf.db[:port_forwards].where(id: id).delete }
          end
        end
      end

      r.on "dns" do
        r.get true do
          @nav = "dns"
          @title = "dns"
          @rows = Naaf.db[:dns_records].order(:name, :value).all
          @auto_rows = Naaf::Zone.auto_records(Naaf.db)
            .select { |rec| rec[:rtype] == "A" && rec[:source] != :client_bare }
          @shadowed = @rows.select { |r| r[:rtype] == "A" }
            .map { |r| Naaf::Zone.normalize(r[:name]) }.to_set
          @forwarders = dns_forwarder_rows
          @clients_by_host = Naaf.db[:clients].select_hash(:hostname, :id)
          @settings = hub_settings
          @dns = snapshot.dns
          @quick = [
            ["Add a record", "#add-record"],
            ["Forward a domain", "#forward-domain"],
            ["Change the upstream", "#zone"]
          ]
          view("dns")
        end

        # The zone's own name and its default upstream. Moved here from
        # settings; the same columns and validators.
        r.post "zone" do
          submit("/dns") do
            Naaf.db[:settings].update(
              dns_domain: param_name(r.params["dns_domain"]),
              dns_upstream: param_ipv4(r.params["dns_upstream"])
            )
          end
        end
      end

      r.on "dns-records" do
        r.get(true) { r.redirect "/dns" }

        r.post true do
          submit("/dns") do
            Naaf.db[:dns_records].insert(
              name: param_name(r.params["name"]),
              rtype: "A",
              value: param_ipv4(r.params["value"]),
              ttl: param_ttl(r.params["ttl"]),
              managed: false
            )
          end
        end

        r.on Integer do |id|
          r.post "delete" do
            submit("/dns") { Naaf.db[:dns_records].where(id: id).delete }
          end
        end
      end

      r.on "dns-forwarders" do
        r.post true do
          submit("/dns") do
            suffix = param_dns_suffix(r.params["suffix"])
            assert_suffix_free!(suffix)
            ip, port = param_dns_server(r.params["server"], r.params["port"])
            Naaf.db[:dns_forwarders].insert(
              suffix: suffix, server: ip, port: port, notes: presence(r.params["notes"])
            )
          end
        end

        r.on Integer do |id|
          r.post "delete" do
            submit("/dns") { Naaf.db[:dns_forwarders].where(id: id, site_id: nil).delete }
          end
        end
      end

      r.on "sites" do
        r.get true do
          @nav = "sites"
          @title = "sites"
          @sites = Naaf.db[:sites].order(:name).all
          @networks = Naaf.db[:site_networks].order(:cidr).all.group_by { |n| n[:site_id] }
          @forwarders = Naaf.db[:dns_forwarders].order(:suffix).all.group_by { |f| f[:site_id] }
          @settings = hub_settings
          @quick = [["Add site", "#add-site"]] +
            @sites.first(5).map { |s| [s[:name], "/sites/#{s[:id]}"] }
          view("sites")
        end

        r.post true do
          submit("/sites") do
            # The only write path here that cannot validate everything up front:
            # apply_site_dns! checks the resolver against this site's networks,
            # which do not exist until the rows below do. A transaction is what
            # keeps a refusal from leaving a half-built site behind.
            Naaf.db.transaction do
              attrs = site_attrs(r.params)
              cidr = param_site_cidr(r.params["cidr"], endpoint: attrs[:endpoint])
              id = Naaf.db[:sites].insert(attrs.merge(created_at: Time.now))
              Naaf.db[:site_networks].insert(site_id: id, cidr: cidr)
              apply_site_dns!(id, r.params)
              @redirect_to = "/sites/#{id}"
            end
          end
        end

        r.on Integer do |id|
          site = Naaf.db[:sites][id: id] || r.halt(404)
          here = "/sites/#{id}"

          r.get true do
            @nav = "sites"
            @title = site[:name]
            @site = site
            @settings = hub_settings
            @networks = Naaf.db[:site_networks].where(site_id: id).order(:cidr).all
            @forwarders = Naaf.db[:dns_forwarders].where(site_id: id).order(:suffix).all
            @quick = [
              ["Add a network", "#networks"],
              ["Forward a domain", "#site-dns"],
              ["Edit the connection", "#connection"],
              ["All sites", "/sites"]
            ]
            view("site")
          end

          r.post true do
            submit(here) do
              Naaf.db.transaction do
                attrs = site_attrs(r.params, except_site_id: id)
                Naaf.db[:site_networks].where(site_id: id).each do |n|
                  param_site_cidr(n[:cidr], endpoint: attrs[:endpoint], except_id: n[:id])
                end
                Naaf.db[:sites].where(id: id).update(attrs)
                apply_site_dns!(id, r.params)
              end
            end
          end

          # The site page's DNS box on its own: the resolver and the domains to
          # add, without re-posting the connection fields.
          r.post "dns" do
            submit(here) do
              Naaf.db.transaction do
                params = r.params.slice("dns_server", "dns_port", "dns_domains")
                params["dns_server"] ||= ""
                apply_site_dns!(id, params)
              end
            end
          end

          r.post "toggle" do
            submit(back(here)) { Naaf.db[:sites].where(id: id).update(enabled: !site[:enabled]) }
          end

          r.post "delete" do
            submit(here) do
              Naaf.db[:sites].where(id: id).delete
              flash["notice"] = "Deleted #{site[:name]}."
              @redirect_to = "/sites"
            end
          end

          r.post "networks" do
            submit(here) do
              Naaf.db[:site_networks].insert(
                site_id: id,
                cidr: param_site_cidr(r.params["cidr"], endpoint: site[:endpoint])
              )
            end
          end

          r.on "networks" do
            r.on Integer do |nid|
              r.post "delete" do
                submit(here) do
                  assert_network_not_last_resolver_path!(id, nid)
                  Naaf.db[:site_networks].where(id: nid, site_id: id).delete
                end
              end
            end
          end

          r.on "forwarders" do
            r.on Integer do |fid|
              r.post "delete" do
                submit(here) { Naaf.db[:dns_forwarders].where(id: fid, site_id: id).delete }
              end
            end
          end
        end
      end

      # Where traffic goes: what split-tunnel clients send to the hub, and
      # where full-tunnel clients leave it.
      r.get "routing" do
        @nav = "routing"
        @title = "routing"
        @settings = hub_settings
        @clients = Naaf.db[:clients].order(:name).all
        @rows = Naaf.db[:extra_routes].order(:client_id, :cidr).all
        @site_routes = Naaf.db[:site_networks]
          .join(:sites, id: :site_id)
          .select(
            Sequel[:site_networks][:cidr],
            Sequel[:sites][:id],
            Sequel[:sites][:name],
            Sequel[:sites][:enabled]
          )
          .order(Sequel[:sites][:name], Sequel[:site_networks][:cidr])
          .all
        @redundant = @rows.to_h { |row|
          [row[:id], @site_routes.find { |s| s[:enabled] && IPAM.overlap?(row[:cidr], s[:cidr]) }]
        }.compact
        @exit = Naaf.db[:exits].first
        @exit_if = Config["NAAF_EXIT_INTERFACE"]
        via = @exit && exit_vpn_host(@exit[:endpoint])
        @exit_via = via && Naaf.db[:clients].where(wg_ip: via).first
        @proxy = ConfigBuilder.proxy_listen(@settings[:server_ip])
        @quick = [
          ["Add a route", "#add-route"],
          [@exit ? "Internet exit" : "Set up an internet exit", "#exit"],
          ["SOCKS5 proxy", "#socks"]
        ]
        view("routing")
      end

      r.on "exit" do
        r.get(true) { r.redirect "/routing#exit" }

        r.post "warp" do
          submit("/routing#exit") do
            assert_exit_slot_free!
            keys = reconciler.helper.genkeys
            begin
              result = Warp.register(keys[:public_key])
            rescue Warp::Error => e
              raise ValidationError, e.message
            end
            Naaf.db[:exits].insert(
              name: "Internet exit",
              provider: "warp",
              privkey: keys[:private_key],
              pubkey: result.pubkey,
              endpoint: result.endpoint,
              address: result.address,
              keepalive: 25,
              mtu: 1280,
              created_at: Time.now
            )
            flash["notice"] = "Registered with Cloudflare WARP."
          end
        end

        r.post true do
          submit("/routing#exit") do
            assert_exit_slot_free!
            attrs = exit_attrs(r.params)
            priv = presence(r.params["privkey"])
            generated = nil
            if priv
              attrs[:privkey] = param_wg_key(priv, label: "Private key")
            else
              keys = reconciler.helper.genkeys
              attrs[:privkey] = keys[:private_key]
              generated = keys[:public_key]
            end
            attrs[:provider] = "manual"
            attrs[:created_at] = Time.now
            Naaf.db[:exits].insert(attrs)
            if generated
              flash["notice"] =
                "Internet exit added. This box's public key is #{generated} — configure that on the remote."
            end
          end
        end

        r.on Integer do |id|
          row = Naaf.db[:exits][id: id] || r.halt(404)

          r.post true do
            submit("/routing#exit") do
              Naaf.db[:exits].where(id: id).update(exit_attrs(r.params, except_exit_id: id))
            end
          end

          r.post "toggle" do
            submit("/routing#exit") do
              # Re-check on the way ON: the client carrying the exit may have
              # been disabled while the exit was off. Disabling is always allowed.
              assert_exit_endpoint!(row[:endpoint], row[:mtu]) unless row[:enabled]
              Naaf.db[:exits].where(id: id).update(enabled: !row[:enabled])
            end
          end

          r.post "delete" do
            submit("/routing#exit") { Naaf.db[:exits].where(id: id).delete }
          end
        end
      end

      r.on "extra-routes" do
        r.get(true) { r.redirect "/routing" }

        r.post true do
          submit(back("/routing")) do
            Naaf.db[:extra_routes].insert(
              client_id: optional_client(r.params["client_id"]),
              cidr: param_cidr(r.params["cidr"])
            )
          end
        end

        r.on Integer do |id|
          r.post "delete" do
            submit(back("/routing")) { Naaf.db[:extra_routes].where(id: id).delete }
          end
        end
      end

      r.get "tools" do
        tools_page
      end

      r.on "troubleshoot" do
        r.get(true) { r.redirect "/tools" }

        # GET, not POST: this reads the database and changes nothing, so the
        # result is bookmarkable and no CSRF token is involved. The form carries
        # both `action` and `hx-get`, so it answers with the whole page when
        # JavaScript is off and swaps the fragment in place when it is not —
        # the same degradation contract the dashboard has with SSE. The access
        # page and a client's page post the same form.
        r.get "flow" do
          begin
            @report = Flow.analyze(Naaf.db, **flow_args(r.params))
          rescue ValidationError => e
            @flow_error = e.message
          end
          if r.env["HTTP_HX_REQUEST"]
            render("troubleshoot/flow", locals: {report: @report, error: @flow_error})
          else
            tools_page
          end
        end

        # POST, unlike the flow tester: these put packets on the wire, so a
        # bookmark, a reload or a browser prefetch must not be able to re-run
        # them. CSRF is already automatic here (check_csrf! unless r.get?) and
        # htmx serializes the hidden field with the form.
        r.post String do |tool|
          r.halt(404) unless DIAG_TOOLS.include?(tool) && Diagnostics.enabled?
          @diag_tool = tool
          begin
            @diag_result = run_diagnostic(tool, r.params)
          rescue ValidationError => e
            @diag_error = e.message
          end
          if r.env["HTTP_HX_REQUEST"]
            render("troubleshoot/output",
              locals: {tool: tool, result: @diag_result, error: @diag_error})
          else
            tools_page
          end
        end
      end

      r.on "settings" do
        r.get true do
          @nav = "settings"
          @title = "settings"
          @settings = hub_settings
          # A backup you never observe is a backup you do not have. One Dir.glob
          # over at most NAAF_BACKUP_KEEP entries — no new state, no new route,
          # and deliberately no download link: that would serve server_privkey
          # and admin_pw_hash over HTTP.
          @backups_enabled = Config.bool("NAAF_BACKUP_ENABLED")
          @backup_dir = Config["NAAF_BACKUP_DIR"]
          @last_backup = @backups_enabled ? Backup.new(Naaf.db).latest : nil
          @proxy = ConfigBuilder.proxy_listen(@settings[:server_ip])
          @app = snapshot.app
          @quick = [
            ["Hub endpoint", "#hub"],
            ["Apply state", "#apply-state"],
            ["Change password", "#password"]
          ]
          view("settings")
        end

        # Change the admin password. No apply! — it touches nothing the kernel sees.
        r.post "password" do
          pw = r.params["password"].to_s
          if pw.length < 8
            flash["error"] = "Password must be at least 8 characters."
          else
            Naaf.db[:settings].update(admin_pw_hash: BCrypt::Password.create(pw))
            flash["notice"] = "Admin password updated."
          end
          r.redirect "/settings"
        end

        # Edit only the safe subset. wg_subnet/server_ip/listen_port/keys are NOT
        # writable here: they change boot-time binds or invalidate every client
        # config (AGENTS.md "Ask first"), so they stay read-only in the UI.
        # The DNS domain and upstream moved to /dns; they are still accepted
        # here when a form sends them, and left alone when it does not.
        r.post true do
          submit("/settings") do
            attrs = {
              endpoint_host: param_host(r.params["endpoint_host"]),
              endpoint_v4: param_ipv4(r.params["endpoint_v4"]),
              endpoint_v6: param_ipv6(r.params["endpoint_v6"]),
              mtu: param_mtu(r.params["mtu"]),
              wan_interface: param_iface(r.params["wan_interface"])
            }
            attrs[:dns_upstream] = param_ipv4(r.params["dns_upstream"]) if r.params.key?("dns_upstream")
            attrs[:dns_domain] = param_name(r.params["dns_domain"]) if r.params.key?("dns_domain")
            Naaf.db[:settings].update(attrs)
          end
        end
      end

      r.post "apply" do
        reconciler.apply!
        r.redirect back("/")
      end
    end
  end
end
