# frozen_string_literal: true

require_relative "helper"
require "bcrypt"
require "rack/mock"
require "naaf/app"

# Stubs so routes run without a live helper/kernel. genkeys returns a distinct,
# predictable key per call so we can trace which client's key ends up where.
class StubHelper
  # How many keypairs have been handed out, so a test can name the key it
  # expects ("PRIV#{n}") without assuming which client id it landed on.
  attr_reader :n

  def initialize
    @n = 0
  end

  def genkeys
    @n += 1
    {public_key: "PUB#{@n}", private_key: "PRIV#{@n}", preshared_key: "PSK#{@n}"}
  end

  def apply(**) = {ok: true}
  def dump = ""
end

class StubReconciler
  attr_reader :helper, :applies

  def initialize
    @helper = StubHelper.new
    @applies = 0
  end

  def apply!
    @applies += 1
    true
  end

  def last_poll_at = nil
  def last_apply_at = nil
  def last_error = nil
end

# Bcrypt once per process: the default cost is tens of milliseconds, and this
# file has ~100 examples that all log in as the same admin.
ADMIN_PW_HASH = BCrypt::Password.create("secret")

# Rack::MockResponse drains a response body eagerly the moment it is built, so a
# stream that loops forever would wedge the whole suite with no timeout to save
# it. A hub that has been published to and then closed makes GET /events finite
# by the same code path production uses at shutdown: wait() drains the pending
# frame and then reports the end.
# A snapshot carrying the shape of a real helper failure. bin/naaf-helper folds
# the child's stderr into the exception it raises, and `wg` echoes an offending
# key verbatim — so this is what a leak would actually look like.
class LeakyMetrics
  attr_reader :hub, :snapshot

  SECRET = "SUPERSECRETKEYSUPERSECRETKEYSUPERSECRETKEY0="

  def initialize
    empty = Naaf::Metrics::Snapshot.empty
    # reconcile_failing is the only field the snapshot carries. reconcile_error
    # is planted here as a field a future change might reintroduce — if a
    # template ever renders free-form helper text again, this test fails.
    @snapshot = empty.with(app: empty.app.merge(
      reconcile_failing: true,
      reconcile_error: "wg-quick failed (1): Key is not the correct length or format: `#{SECRET}'"
    ).freeze).freeze
    @hub = Naaf::Metrics::Hub.new
    @hub.publish(@snapshot)
    @hub.close
  end
end

# Serves a snapshot with specific sections overridden, so a fragment can be
# rendered in a state the fixtures cannot reach (a full disk, a dead reconciler).
class StubMetrics
  attr_reader :snapshot, :hub

  def initialize(**sections)
    empty = Naaf::Metrics::Snapshot.empty
    # peers and interfaces are lists and are replaced wholesale; every other
    # section is a flat Hash, so an override there names only the keys it cares
    # about and inherits the rest of the empty snapshot.
    merged = sections.to_h { |k, v|
      [k, v.is_a?(Array) ? v.freeze : empty.public_send(k).merge(v).freeze]
    }
    @snapshot = empty.with(**merged).freeze
    @hub = Naaf::Metrics::Hub.new
    @hub.publish(@snapshot)
    @hub.close
  end
end

class ScriptedMetrics
  attr_reader :hub, :snapshot

  def initialize(frames = 1)
    @hub = Naaf::Metrics::Hub.new
    @snapshot = Naaf::Metrics::Snapshot.empty
    frames.times { @hub.publish(@snapshot) }
    @hub.close
  end
end

describe "Naaf::App integration" do
  before do
    reset_db!(
      server_pubkey: "SRVPUB", server_ip: "10.8.0.1", endpoint_v4: "203.0.113.5",
      wg_subnet: "10.8.0.0/24", mtu: 1420, listen_port: 51820, dns_domain: "vpn",
      admin_pw_hash: ADMIN_PW_HASH
    )
    Naaf::App.reconciler = StubReconciler.new
    Naaf::App.metrics = nil
    @app = Naaf::App.app
    @cookie = nil
  end

  # --- a tiny cookie-jar HTTP client over Rack::MockRequest ---
  def mr = Rack::MockRequest.new(@app)

  def cookie_env = @cookie ? {"HTTP_COOKIE" => @cookie} : {}

  def remember_cookie(res)
    sc = res.headers["set-cookie"] || res.headers["Set-Cookie"]
    sc = sc.first if sc.is_a?(Array)
    @cookie = sc.to_s.split(";").first unless sc.to_s.empty?
  end

  def get(path, accept: "text/html,application/xhtml+xml")
    res = mr.get(path, cookie_env.merge("HTTP_ACCEPT" => accept))
    remember_cookie(res)
    res
  end

  def post(path, params)
    res = mr.post(path, cookie_env.merge(params: params))
    remember_cookie(res)
    res
  end

  # The layout renders an /apply form before the page body, so grab the token
  # that belongs to the specific form action, not merely the first on the page.
  def csrf_for(body, action)
    body[/action="#{Regexp.escape(action)}"[^>]*>.*?name="_csrf" value="([^"]+)"/m, 1]
  end

  def login!
    body = get("/login").body
    post("/login", "password" => "secret", "_csrf" => csrf_for(body, "/login"))
  end

  # Returns the actual new client id (ids are AUTOINCREMENT — never assume 1).
  def add_client(name, pubkey: "")
    body = get("/clients").body
    post("/clients", "name" => name, "hostname" => name, "pubkey" => pubkey,
      "_csrf" => csrf_for(body, "/clients"))
    Naaf.db[:clients].where(name: name).get(:id)
  end

  # The page a form now lives on. The resource POST paths kept their names when
  # the pages were regrouped, so a test names the resource and this finds the
  # page: a row's own page for a client or site, the grouped page otherwise.
  # The forms moved pages when the UI was restructured; map the old list
  # path a test names to the page that now carries the form.
  def form_page(list_path, action)
    if (id = action[%r{\A/(?:sites|clients)/(\d+)}, 1])
      "#{list_path}/#{id}"
    else
      {
        "/exposed-ports" => "/access", "/port-forwards" => "/access",
        "/extra-routes" => "/routing", "/exit" => "/routing",
        "/dns-records" => "/dns", "/troubleshoot" => "/tools"
      }.fetch(list_path, list_path)
    end
  end

  # Fetch the form on `list_path`, lift the token bound to `action`, then post to
  # `action`. For an add form list_path == action; for a row action (delete /
  # toggle) the token still lives on the list page.
  def post_form(list_path, action, params)
    body = get(form_page(list_path, action)).body
    post(action, params.merge("_csrf" => csrf_for(body, action)))
  end

  # Two tabs open on the same list: the first deletes a row, the second still
  # has the page — and its token — for that row and clicks toggle or delete.
  # Lifting the token while the row exists is the only way to reach the id
  # guards at all, since check_csrf! runs before any route body.
  def post_stale(list_path, action, table, id, params = {})
    body = get(form_page(list_path, action)).body
    token = csrf_for(body, action)
    Naaf.db[table].where(id: id).delete
    post(action, params.merge("_csrf" => token))
  end

  it "logs in with a request-specific CSRF token and reaches the dashboard" do
    expect(login!.status).to be == 302
    expect(get("/clients").status).to be == 200
  end

  # Every other dashboard test runs against clients with a NULL last_handshake_at,
  # which short-circuits the view's `ago` helper before it does any arithmetic.
  it "renders the dashboard for a client that has actually handshaked" do
    login!
    add_client("nas")
    Naaf.db[:clients].where(name: "nas").update(
      last_handshake_at: Time.now - 7200, endpoint: "81.82.83.84:51820",
      rx_bytes: 12_345_678, tx_bytes: 9_876_543
    )
    res = get("/clients")
    expect(res.status).to be == 200
    expect(res.body).to be(:include?, "2h ago")
  end

  it "redirects the dashboard to /login when unauthenticated" do
    res = get("/")
    expect(res.status).to be == 302
    expect(res.headers["location"]).to be == "/login"
  end

  # --- the client list, moved from / to /clients ---

  # --- the dashboard at / ---

  it "serves the dashboard at /" do
    login!
    res = get("/")
    expect(res.status).to be == 200
    expect(res.body).to be(:include?, "status")
    expect(res.body).to be(:include?, "packet path")
    expect(res.body).to be(:include?, "peers")
  end

  # The add form lives on /clients and nowhere else. If it ever appeared here
  # too, add_client's csrf_for would silently lift a token from the wrong page
  # and the two would drift apart without any test noticing.
  it "keeps the add-client form off the dashboard" do
    login!
    expect(get("/").body.include?('action="/clients"')).to be == false
  end

  # Before the collector has ever ticked — and forever on a box with no /proc —
  # every panel still has to render. An empty snapshot carries every key a
  # fragment touches, so the formatters turn the gaps into em dashes.
  it "renders every panel before the collector has produced anything" do
    login!
    Naaf::App.metrics = nil
    body = get("/").body

    expect(body).to be(:include?, "—")
    expect(body).not.to be(:match?, /NaN|Infinity/)
  end

  it "serves each fragment as a plain GET so the page works without the stream" do
    login!
    Naaf::Metrics::FRAGMENTS.each do |name|
      res = get("/metrics/#{name}")
      expect(res.status).to be == 200
      expect(res.body.include?("<html")).to be == false # a fragment, not a page
      expect(res.body).not.to be(:match?, /NaN|Infinity/)
    end
  end

  # The fragment name is interpolated into a template path, so the whitelist is
  # load-bearing rather than a convenience.
  it "serves only whitelisted fragment names" do
    login!
    expect(get("/metrics/nope").status).to be == 404
    expect(get("/metrics/..%2Fsettings").status).to be == 404
  end

  it "streams the fragments as named SSE events" do
    login!
    Naaf::App.metrics = ScriptedMetrics.new
    res = get("/events")

    expect(res.status).to be == 200
    expect(res.headers["content-type"]).to be == "text/event-stream"
    expect(res.headers["cache-control"]).to be == "no-store"
    # protocol-rack turns a Content-Length into a hard transport length and
    # raises on the first chunk past it, so the stream must not carry one.
    expect(res.headers.key?("content-length")).to be == false

    expect(res.body).to be(:include?, "retry: 3000")
    Naaf::Metrics::LIVE_FRAGMENTS.each do |name|
      expect(res.body).to be(:match?, /^event: #{name}$/)
    end
    # Configuration, not telemetry: swapping it every couple of seconds would
    # destroy text selection and focus inside it for no new information.
    expect(res.body).not.to be(:match?, /^event: policy$/)
    # Every payload line carries its own data: prefix — the first bare newline
    # in a data: line would terminate the event and drop the rest of the panel.
    expect(res.body.lines.grep_v(/\A(event:|data:|retry:|:|\n)/)).to be(:empty?)
  end

  # EventSource follows a 302, gets HTML, and fails with no retry of its own —
  # so a redirect here reads to the user as a dashboard that silently froze.
  it "answers an unauthenticated stream request with 401, not a redirect" do
    expect(get("/events").status).to be == 401
  end

  # htmx follows a redirect transparently and would swap the login page into
  # whichever panel asked for a fragment.
  it "bounces a lapsed htmx request with HX-Redirect rather than a redirect" do
    res = mr.get("/metrics/kpis", "HTTP_HX_REQUEST" => "true")
    expect(res.status).to be == 204
    expect(res.headers["HX-Redirect"]).to be == "/login"
  end

  it "still redirects an ordinary browser request to the login form" do
    expect(get("/metrics/kpis").status).to be == 302
  end

  # An EventSource cannot navigate the tab, so without this the page just
  # freezes when the session lapses and the extension retries forever.
  it "keeps an auth canary on the page that can bounce a lapsed tab" do
    login!
    body = get("/").body
    expect(body).to be(:match?, /hx-get="\/metrics\/health"[^>]*hx-trigger="every 60s"/)
    expect(body).to be(:include?, 'hx-swap="none"')
  end

  # The wrapper carrying hx-ext/sse-connect must never itself be swapped: htmx
  # re-processing it opens a second EventSource and leaks the first.
  it "keeps the stream wrapper out of every swap target" do
    login!
    body = get("/").body
    Naaf::Metrics::FRAGMENTS.each do |name|
      fragment = get("/metrics/#{name}").body
      expect(fragment.include?("sse-connect")).to be == false
      expect(fragment.include?("hx-ext")).to be == false
    end
    expect(body.scan("sse-connect").length).to be == 1
  end

  # The reconciler records the exception CLASS and never its message, because
  # the message can carry the WireGuard server private key. This asserts the
  # rendered output rather than the snapshot, since rendering is what would
  # actually put it in front of an admin and onto every open stream.
  it "never renders a helper failure message into a fragment or a frame" do
    login!
    Naaf::App.metrics = LeakyMetrics.new

    %w[app health].each do |name|
      body = get("/metrics/#{name}").body
      expect(body.include?(LeakyMetrics::SECRET)).to be == false
      expect(body).not.to be(:match?, %r{[A-Za-z0-9+/]{43}=})
    end

    frames = get("/events").body
    expect(frames.include?(LeakyMetrics::SECRET)).to be == false
    expect(frames).not.to be(:match?, %r{[A-Za-z0-9+/]{43}=})
  end

  # A tile in trouble colours its own edge, so it can be found without reading
  # the whole page. The colour is never the only signal — each of these tiles
  # also states the problem in words or numbers.
  describe "state borders" do
    it "leaves a healthy tile unmarked" do
      login!
      Naaf::App.metrics = StubMetrics.new(system: {mem_pct: 40.0, conntrack_pct: 5.0})
      body = get("/metrics/kpis").body
      expect(body.include?("naaf-alert")).to be == false
      expect(body.include?("naaf-warn")).to be == false
    end

    it "marks memory as a fault past 90% and a warning past 80%" do
      login!
      Naaf::App.metrics = StubMetrics.new(system: {mem_pct: 93.0})
      expect(get("/metrics/kpis").body).to be(:include?, "naaf-alert")

      Naaf::App.metrics = StubMetrics.new(system: {mem_pct: 84.0})
      body = get("/metrics/kpis").body
      expect(body).to be(:include?, "naaf-warn")
      expect(body.include?("naaf-alert")).to be == false
    end

    it "marks a conntrack table filling up" do
      login!
      Naaf::App.metrics = StubMetrics.new(system: {conntrack_pct: 88.0})
      expect(get("/metrics/kpis").body).to be(:include?, "naaf-warn")
    end

    it "marks the pipeline when no peer is connected" do
      login!
      Naaf::App.metrics = StubMetrics.new(pipeline: {verdict: :stalled, message: "x"})
      expect(get("/metrics/pipeline").body).to be(:include?, "naaf-alert")
    end

    it "marks a failing reconciler as a fault and absent backups as a warning" do
      login!
      Naaf::App.metrics = StubMetrics.new(app: {reconcile_failing: true, backups_enabled: true})
      expect(get("/metrics/app").body).to be(:include?, "naaf-alert")

      Naaf::App.metrics = StubMetrics.new(app: {backups_enabled: false})
      body = get("/metrics/app").body
      expect(body).to be(:include?, "naaf-warn")
      expect(body.include?("naaf-alert")).to be == false
    end
  end

  # Every other fragment test runs against an empty snapshot, so each of these
  # panels has only ever rendered its "nothing here yet" arm. The populated arm
  # is the one an operator actually looks at, and it is where the arithmetic is.
  describe "panels with something in them" do
    # The shape lib/naaf/metrics/collector.rb hands each fragment. The defaults
    # describe a peer nothing has been measured for yet, so a test names only
    # the fields it is about.
    def peer(name:, id: 1, **over)
      {
        id: id, name: name, hostname: name, wg_ip: "10.8.0.2",
        enabled: true, online: false, last_handshake_at: nil, endpoint: nil,
        rx_bytes: 0, tx_bytes: 0, rx_bps: nil, tx_bps: nil,
        rx_series: [].freeze, tx_series: [].freeze
      }.merge(over).freeze
    end

    def iface(name:, **over)
      {
        name: name, role: nil, rx_bps: nil, tx_bps: nil, rx_pps: nil, tx_pps: nil,
        rx_errs: 0, tx_errs: 0, rx_drop: 0, tx_drop: 0,
        rx_series: [].freeze, tx_series: [].freeze
      }.merge(over).freeze
    end

    # Pair each row's name cell with the chip in that same row. Asserting the
    # set of chips alone would pass for a three-way branch whose arms had been
    # swapped, which is the mistake that puts "online" beside a disabled peer.
    def chips_by_name(body)
      body.scan(%r{<tr>(.*?)</tr>}m).flatten.filter_map { |row|
        name = row[%r{<td>\s*(?:<a [^>]*>)?([^<]+)}m, 1]
        chip = row[%r{<span class="nf-label nf-label--\w+">([A-Z]+)}, 1]
        name && chip && [name.strip, chip.downcase]
      }.to_h
    end

    # wg[:online]/[:enabled] count clients ONLY, because Collector#judge's stall
    # detector reads them and one online site would mask a total client outage.
    # The label has to agree with that, or the strip contradicts the Peers panel
    # directly below it.
    it "counts clients and sites apart, and labels each for what it is" do
      login!
      Naaf::App.metrics = StubMetrics.new(
        wg: {total: 2, enabled: 2, online: 1, sites_total: 3, sites_enabled: 3,
             sites_online: 2, rx_bps: 4096.0, tx_bps: 1024.0, interval: 30.0}
      )
      health = get("/metrics/health").body
      expect(health).to be(:include?, "CLIENTS UP")
      expect(health).to be(:include?, "SITES UP")
      expect(health).not.to be(:include?, "PEERS UP")
      expect(health).to be(:include?, ">1/2 CLIENTS UP<")
      expect(health).to be(:include?, ">2/3 SITES UP<")

      kpis = get("/metrics/kpis").body
      expect(kpis).to be(:include?, "1 of 2 clients up")
      expect(kpis).to be(:include?, "2 of 3 sites up")
    end

    # A box with no sites should not grow an empty chip.
    it "hides the sites chip entirely when there are none" do
      login!
      Naaf::App.metrics = StubMetrics.new(wg: {total: 1, enabled: 1, online: 1})
      expect(get("/metrics/health").body).not.to be(:include?, "SITES UP")
      expect(get("/metrics/kpis").body).not.to be(:include?, "sites up")
    end

    # Every other example renders this panel empty, which never reaches the
    # branch that draws the bar -- and a share of exactly 0.0 is truthy, so the
    # "unknown" guard does not cover it.
    it "shows a share as a number, and never floors a real zero up to one" do
      login!
      talker = ->(name, share, **over) {
        {name: name, kind: :client, rx_bps: 0.0, tx_bps: 0.0,
         rx_bytes: 0, tx_bytes: 0, share: share}.merge(over).freeze
      }
      Naaf::App.metrics = StubMetrics.new(talkers: [
        talker["busy", 99.5, kind: :site, rx_bps: 4096.0, tx_bps: 1024.0],
        talker["trickle", 0.4],
        talker["quiet", 0.0],
        talker["unmeasured", nil]
      ])
      body = get("/metrics/talkers").body

      values = body.scan(/<progress[^>]*value="(\d+)"/m).flatten
      expect(values).to be == ["100", "1", "0"] # a sliver for 0.4%, nothing for 0.0
      # The number itself must be OUTSIDE the element: <progress> treats its
      # children as fallback content and does not render them.
      expect(body).not.to be(:match?, %r{<progress[^>]*>\s*[^<\s]})
      expect(body).to be(:include?, "under 1%")   # Format.pct, for 0.4
      expect(body).to be(:include?, "0%")
      expect(body).to be(:include?, ">site<")
      expect(body).not.to be(:match?, /NaN|Infinity/)
    end

    it "gives every peer the status chip it has earned" do
      login!
      Naaf::App.metrics = StubMetrics.new(peers: [
        peer(name: "nas", id: 1, wg_ip: "10.8.0.2", kind: :client, online: true,
          last_handshake_at: Time.now - 30, endpoint: "81.82.83.84:51820",
          rx_bps: 2048.0, tx_bps: 512.0, rx_series: [1024.0, 2048.0]),
        peer(name: "laptop", id: 2, wg_ip: "10.8.0.3", last_handshake_at: Time.now - 7200),
        peer(name: "old-phone", id: 3, wg_ip: "10.8.0.4", enabled: false, online: true)
      ])
      body = get("/metrics/clients").body

      # A disabled peer that the kernel still counts as up is the case the
      # order of the arms exists for: the admin turned it off, so say so.
      expect(chips_by_name(body)).to be == {
        "nas" => "online", "laptop" => "idle", "old-phone" => "disabled"
      }
      expect(body.include?("No clients yet")).to be == false
    end

    it "lists a site among the peers" do
      login!
      Naaf::App.metrics = StubMetrics.new(peers: [
        peer(name: "nas", id: 1, wg_ip: "10.8.0.2"),
        peer(name: "room", id: 2, kind: :site, wg_ip: nil, cidrs: ["192.168.1.0/24"])
      ])
      body = get("/metrics/clients").body
      expect(body).to be(:include?, "room")
      expect(body).to be(:include?, "site")
      expect(body).to be(:include?, "192.168.1.0/24")
    end

    # An operator reading "976.6 KB" beside a peer that has moved a megabyte
    # both ways cannot tell whether the column is stale or half-blind.
    it "totals a peer's traffic in both directions, not just inbound" do
      login!
      Naaf::App.metrics = StubMetrics.new(peers: [
        peer(name: "nas", rx_bytes: 1_000_000, tx_bytes: 48_576)
      ])
      body = get("/metrics/clients").body

      # Anchored to the total cell: a bare "1 MB" would also match the In or Out
      # column if a later fixture gave this peer a rate.
      expect(body).to be(:match?, %r{nf-num nf-small">\s*1 MB\s*</td>}) # 1_000_000 + 48_576 is exactly 1 MiB
      expect(body.include?("976.6 KB")).to be == false
    end

    # The table is the table view for the sparkline beside it; a peer with a
    # measured series and one with nothing measured have to coexist in it.
    it "draws a peer's throughput trend without inventing a line for an unmeasured one" do
      login!
      Naaf::App.metrics = StubMetrics.new(peers: [
        peer(name: "nas", rx_series: [512.0, 4096.0, 2048.0]),
        peer(name: "laptop", wg_ip: "10.8.0.3")
      ])
      body = get("/metrics/clients").body

      expect(body).to be(:include?, "<title>nas inbound throughput</title>")
      expect(body).to be(:include?, "<title>laptop inbound throughput</title>")
      expect(body.scan("naaf-line").length).to be == 1
      expect(body).not.to be(:match?, /NaN|Infinity/)
    end

    # Unknown is not zero: a peer whose rate has not been sampled yet must read
    # as an em dash, or a live tunnel looks dead for a whole poll interval.
    it "leaves an unmeasured peer's rate and endpoint as em dashes" do
      login!
      Naaf::App.metrics = StubMetrics.new(peers: [peer(name: "nas")])
      body = get("/metrics/clients").body

      expect(body.scan("—").length).to be == 3 # in, out, endpoint
      expect(body.include?("0 B/s")).to be == false
    end

    it "names each interface and labels the two that carry the tunnel" do
      login!
      Naaf::App.metrics = StubMetrics.new(interfaces: [
        iface(name: "ens3", role: :wan, rx_bps: 1_048_576.0, tx_bps: 2048.0,
          rx_pps: 900.0, rx_errs: 2, tx_errs: 1, rx_drop: 3, tx_drop: 4,
          rx_series: [1024.0, 2048.0]),
        iface(name: "wg0", role: :wg, rx_bps: 4096.0, tx_bps: 1024.0, rx_pps: 12.0),
        iface(name: "docker0")
      ])
      body = get("/metrics/interfaces").body

      expect(body).to be(:include?, ">ens3</span>")
      expect(body).to be(:include?, ">wg0</span>")
      expect(body).to be(:include?, ">docker0</span>")
      expect(body).to be(:include?, ">wan</span>")
      expect(body).to be(:include?, ">tunnel</span>")
      # An interface with no role gets no chip at all, rather than being called
      # a tunnel because the ternary only ever asked "is it the wan".
      expect(body.scan(%r{<span class="naaf-chip">(?:wan|tunnel|exit)</span>}).length).to be == 2
      expect(body).to be(:include?, "1 MB/s")
      expect(body).not.to be(:match?, /NaN|Infinity/)
      expect(body.include?("is not readable here")).to be == false
    end

    # Errors and drops are each summed over both directions. Reporting only the
    # inbound half hides a NIC dropping everything it is asked to transmit.
    it "sums an interface's errors and drops across both directions" do
      login!
      Naaf::App.metrics = StubMetrics.new(interfaces: [
        iface(name: "ens3", role: :wan, rx_errs: 1_200, tx_errs: 34, rx_drop: 5, tx_drop: 6)
      ])
      body = get("/metrics/interfaces").body

      expect(body).to be(:match?, %r{title="since boot">\s*1,234\s*</td>})
      expect(body).to be(:match?, %r{nf-num nf-small">\s*11\s*</td>})
    end

    it "lists the busiest names and clients once the resolver has answered anything" do
      login!
      Naaf::App.metrics = StubMetrics.new(dns: {
        qps: 4.5, total: 2_400, local: 400, upstream: 2_000, local_pct: 16.7,
        top_domains: [["example.com", 1_234], ["nas.vpn", 12]].freeze,
        top_clients: [["10.8.0.2", 2_000], ["10.8.0.3", 400]].freeze,
        outcomes: {upstream_fail: 3, servfail: 2, aaaa_suppressed: 9}.freeze
      })
      body = get("/metrics/dns").body

      expect(body).to be(:include?, "example.com")
      expect(body).to be(:include?, "1,234")
      expect(body).to be(:include?, "10.8.0.2")
      expect(body).to be(:include?, "2,000")
      # Both columns populated means neither "nothing yet" arm may show — a
      # single shared guard would blank one of them.
      expect(body.include?("nothing yet")).to be == false
      expect(body).to be(:match?, /nf-label--down">FAILED 3</)
      expect(body).to be(:match?, /nf-label--down">SERVFAIL 2</)
      expect(body).to be(:include?, "AAAA suppressed")
      expect(body).not.to be(:match?, /NaN|Infinity/)
    end

    # A resolver that answers everything locally still has clients; only the
    # names column is empty. The two guards are independent for that reason.
    it "keeps the empty half of the DNS panel labelled while the other half fills" do
      login!
      Naaf::App.metrics = StubMetrics.new(dns: {
        top_domains: [].freeze, top_clients: [["10.8.0.2", 12]].freeze
      })
      body = get("/metrics/dns").body

      expect(body.scan("nothing yet").length).to be == 1
      expect(body).to be(:include?, "10.8.0.2")
    end

    # A dashboard is one page, so a peer table that raises takes every panel
    # with it — including the ones that were fine.
    it "renders the whole dashboard with peers, interfaces and names present" do
      login!
      Naaf::App.metrics = StubMetrics.new(
        peers: [peer(name: "nas", online: true, last_handshake_at: Time.now - 30)],
        interfaces: [iface(name: "wg0", role: :wg, rx_bps: 4096.0)],
        dns: {top_domains: [["example.com", 7]].freeze}
      )
      res = get("/")

      expect(res.status).to be == 200
      expect(res.body).to be(:include?, ">ONLINE<")
      expect(res.body).to be(:include?, ">wg0</span>")
      expect(res.body).to be(:include?, "example.com")
      expect(res.body).not.to be(:match?, /NaN|Infinity/)
    end
  end

  it "shows a live indicator while the stream is on" do
    login!
    body = get("/").body
    expect(body).to be(:include?, %(<span class="naaf-live">live</span>))
  end

  it "serves the vendored SSE extension and the stylesheet, cacheably" do
    %w[/htmx-ext-sse.min.js /naaf.css].each do |path|
      res = mr.get(path)
      expect(res.status).to be == 200
      expect(res.headers["cache-control"]).to be_nil
    end
  end

  it "serves the client list at /clients" do
    login!
    res = get("/clients")
    expect(res.status).to be == 200
    expect(res.body).to be(:include?, "Add client")
    expect(res.body).to be(:include?, %(<h1 class="nf-box__title">clients</h1>))
  end

  it "guards /clients behind the same auth gate as every other page" do
    res = get("/clients")
    expect(res.status).to be == 302
    expect(res.headers["location"]).to be == "/login"
  end

  it "keeps a toggle on the client's page, and sends a delete back to the list" do
    login!
    dave = add_client("dave")

    body = get("/clients/#{dave}").body
    toggled = post("/clients/#{dave}/toggle",
      "_csrf" => csrf_for(body, "/clients/#{dave}/toggle"))
    expect(toggled.headers["location"]).to be == "/clients/#{dave}"

    body = get("/clients/#{dave}").body
    deleted = post("/clients/#{dave}/delete",
      "_csrf" => csrf_for(body, "/clients/#{dave}/delete"))
    expect(deleted.headers["location"]).to be == "/clients"
  end

  it "opens a newly added client's own page, where its config is" do
    login!
    body = get("/clients").body
    res = post("/clients", "name" => "erin", "hostname" => "erin", "pubkey" => "",
      "_csrf" => csrf_for(body, "/clients"))
    erin = Naaf.db[:clients].where(name: "erin").get(:id)
    expect(res.headers["location"]).to be == "/clients/#{erin}"
    page = get("/clients/#{erin}").body
    expect(page).to be(:include?, "waiting for a one-time download")
    expect(page).to be(:include?, %(href="/clients/#{erin}/config/split"))
  end

  it "lists every client on its own page, linked by name" do
    login!
    erin = add_client("erin")
    body = get("/clients").body
    expect(body).to be(:include?, %(<a href="/clients/#{erin}">erin</a>))
    expect(get("/clients/9999").status).to be == 404
  end

  # The list is matched with `r.get true`. A bare `r.get` would match any GET
  # under /clients and swallow these two before they ever reached a handler,
  # which is the one ordering mistake available here.
  it "still routes the per-client config and QR downloads" do
    login!
    frank = add_client("frank")

    conf = get("/clients/#{frank}/config/split")
    expect(conf.status).to be == 200
    expect(conf.headers["content-type"]).to be == "text/plain"

    qr = get("/clients/#{frank}/qr/split")
    expect(qr.status).to be == 200
    expect(qr.headers["content-type"]).to be == "image/svg+xml"
  end

  it "leaves the client list reachable from the navigation" do
    login!
    expect(get("/clients").body).to be(:include?, 'href="/clients"')
  end

  # Falcon installs a *shared* HTTP cache by default. It stores 302s, keys only on
  # method+path, and looks the entry up before checking whether the request is
  # cacheable — so it ignores the session cookie on the way in. A logged-out
  # GET / (302 -> /login, no Set-Cookie) would be stored and then replayed to
  # authenticated users forever, since the entry carries no max-age. bin/naaf
  # passes cache: false; no-store is the second, in-app barrier that also keeps
  # the pages out of browser and proxy caches.
  it "marks every app response no-store, including redirects" do
    expect(get("/").headers["cache-control"]).to be == "no-store"
    expect(get("/login").headers["cache-control"]).to be == "no-store"
    login!
    expect(get("/clients").headers["cache-control"]).to be == "no-store"
    expect(get("/access").headers["cache-control"]).to be == "no-store"
  end

  it "keeps a client config and its QR out of every cache — they carry a private key" do
    login!
    erin = add_client("erin")
    expect(get("/clients/#{erin}/config/split").headers["cache-control"]).to be == "no-store"
    expect(get("/clients/#{erin}/qr/split").headers["cache-control"]).to be == "no-store"
  end

  it "leaves the vendored assets cacheable" do
    expect(get("/naaf-ds.css").headers["cache-control"]).to be_nil
  end

  it "sends an already-authenticated admin away from the login form" do
    login!
    res = get("/login")
    expect(res.status).to be == 302
    expect(res.headers["location"]).to be == "/"
  end

  it "returns to the originally requested page after logging in" do
    expect(get("/access").headers["location"]).to be == "/login"
    expect(login!.headers["location"]).to be == "/access"
  end

  # A browser fetches /favicon.ico unprompted, and that request hits the auth
  # gate too. Recording it would land the admin on a 404 after logging in.
  it "does not let a browser sub-resource request hijack the post-login page" do
    get("/access")
    get("/favicon.ico", accept: "image/avif,image/webp,image/*,*/*;q=0.8")
    expect(login!.headers["location"]).to be == "/access"
  end

  it "takes the post-login destination from the session, never from a request param" do
    get("/access") # the only thing that may set return_to
    body = get("/login").body
    res = post("/login", "password" => "secret", "_csrf" => csrf_for(body, "/login"),
      "return_to" => "/settings")
    expect(res.headers["location"]).to be == "/access"
  end

  # `GET //evil.example.com/` leaves PATH_INFO protocol-relative, so an unguarded
  # return_to would redirect off-site after login. Rack::MockRequest normalizes
  # the "//" away, so drive the guard directly — verified against a live server too.
  it "refuses to bounce the post-login redirect off-site" do
    scope = Naaf::App.allocate
    def scope.session = @session ||= {}

    scope.session["return_to"] = "//evil.example.com/"
    expect(scope.safe_return_to).to be == "/"

    scope.session["return_to"] = "https://evil.example.com/"
    expect(scope.safe_return_to).to be == "/"

    scope.session["return_to"] = "/exposed-ports"
    expect(scope.safe_return_to).to be == "/exposed-ports"

    expect(scope.safe_return_to).to be == "/" # consumed, so it cannot replay
  end

  # The auth gate used to sit below check_csrf!, so a POST from a page whose
  # session had lapsed failed the CSRF check first and surfaced as a bare 500.
  it "sends a lapsed-session POST back to the login form instead of erroring" do
    login!
    body = get("/clients").body
    token = csrf_for(body, "/apply")
    @cookie = nil # session gone: browser restart, expiry, server-side clear
    res = post("/apply", "_csrf" => token)
    expect(res.status).to be == 302
    expect(res.headers["location"]).to be == "/login"
  end

  it "binds the one-shot private key to its client — never leaks it into another client's config" do
    login!
    alice = add_client("alice") # -> PRIV1
    bob = add_client("bob")     # -> PRIV2 (session slot now holds bob's key)

    alice_conf = get("/clients/#{alice}/config/split").body
    expect(alice_conf.include?("PRIV1")).to be == false # alice's own key already superseded
    expect(alice_conf.include?("PRIV2")).to be == false # and bob's key must NEVER appear here
    expect(alice_conf).to be(:include?, "REPLACE_WITH_YOUR_PRIVATE_KEY")

    bob_conf = get("/clients/#{bob}/config/split").body
    expect(bob_conf).to be(:include?, "PrivateKey = PRIV2")
  end

  it "does not leak a pending key into another client's QR" do
    login!
    alice = add_client("alice") # -> PRIV1
    add_client("bob")           # -> PRIV2 pending
    qr = get("/clients/#{alice}/qr/split") # alice's QR while bob's key is pending
    expect(qr.status).to be == 200
    expect(qr.body.include?("PRIV2")).to be == false
  end

  it "consumes the one-shot key on download; a second download yields the placeholder" do
    login!
    carol = add_client("carol") # -> PRIV1
    first = get("/clients/#{carol}/config/split").body
    expect(first).to be(:include?, "PrivateKey = PRIV1")
    second = get("/clients/#{carol}/config/split").body
    expect(second.include?("PRIV1")).to be == false
    expect(second).to be(:include?, "REPLACE_WITH_YOUR_PRIVATE_KEY")
  end

  # The QR is a peek, not a take: scanning it does not spend the key, so the
  # admin can still download the .conf for the same client afterwards.
  it "does not consume the one-shot key when rendering the QR" do
    login!
    quinn = add_client("quinn") # -> PRIV1
    expect(get("/clients/#{quinn}/qr/split").status).to be == 200
    expect(get("/clients/#{quinn}/config/split").body).to be(:include?, "PrivateKey = PRIV1")
  end

  # A successful ws download spends the key exactly like a plain one.
  it "consumes the one-shot key on a successful ws download" do
    login!
    rex = add_client("rex") # -> PRIV1
    with_wstunnel do
      expect(get("/clients/#{rex}/config/split-ws").body).to be(:include?, "PrivateKey = PRIV1")
      expect(get("/clients/#{rex}/config/split-ws").body)
        .to be(:include?, "REPLACE_WITH_YOUR_PRIVATE_KEY")
    end
  end

  # The availability guard is NOT a sufficient precondition for render():
  # ConfigBuilder raises ArgumentError for every one of these wstunnel
  # misconfigurations well after the flavor has been judged available, and each
  # one used to be reached with the session stash already deleted — permanently
  # destroying the only copy of a freshly generated private key whose sole
  # recovery is deleting and re-adding the client. The key must survive a 500.
  it "keeps the one-shot key when a ws render fails" do
    login!
    cells = {
      "unprovisioned path prefix" => {"NAAF_WSTUNNEL_PATH_PREFIX" => nil},
      "malformed path prefix" => {"NAAF_WSTUNNEL_PATH_PREFIX" => "not a prefix!"},
      "malformed SNI" => {"NAAF_WSTUNNEL_SNI" => "a b"},
      "out-of-range port" => {"NAAF_WSTUNNEL_PORT" => "99999"},
      "unrecognised TLS_VERIFY" => {"NAAF_WSTUNNEL_TLS_VERIFY" => "yes"},
      "verify + SNI without ACME" => {
        "NAAF_WSTUNNEL_TLS_VERIFY" => "on",
        "NAAF_WSTUNNEL_SNI" => "www.example.com",
        "NAAF_ACME_ENABLED" => "0"
      }
    }
    cells.each_with_index do |(label, env), i|
      who = add_client("burn#{i}") # -> a fresh PRIV stashed against this id
      key = "PrivateKey = PRIV#{Naaf::App.reconciler.helper.n}"
      with_wstunnel(env) do
        expect(get("/clients/#{who}/config/split-ws").status).to be == 500
      end
      conf = get("/clients/#{who}/config/split").body
      # The label rides along so a failure names the cell that burned the key.
      expect([label, conf.include?(key)]).to be == [label, true]
    end
  end

  # --- the wstunnel flavors, which exist only when the server half is on ---

  it "refuses a ws config while wstunnel is disabled, and serves one when it is on" do
    login!
    hank = add_client("hank")

    expect(get("/clients/#{hank}/config/split-ws").status).to be == 404
    expect(get("/clients/#{hank}/config/split-ws-nodns").status).to be == 404

    with_wstunnel do
      res = get("/clients/#{hank}/config/split-ws")
      expect(res.status).to be == 200
      expect(res.headers["content-type"]).to be == "text/plain"
      expect(res.headers["cache-control"]).to be == "no-store"
      # WireGuard dials the local relay; the real endpoint only appears in the
      # wss:// URL the PreUp hook hands to wstunnel.
      expect(res.body).to be(:include?, "Endpoint = 127.0.0.1:51820")
      expect(res.body).to be(:include?, "wss://203.0.113.5:443")
    end
  end

  # ConfigBuilder#render raises ArgumentError for an unknown flavor, and
  # error_handler flattens that into a 500 "Internal error". A path nobody
  # routes is a 404.
  it "answers an unknown config flavor with 404 rather than a server error" do
    login!
    ivy = add_client("ivy")
    expect(get("/clients/#{ivy}/config/bogus").status).to be == 404
    expect(get("/clients/#{ivy}/config/..%2Fsettings").status).to be == 404
  end

  # A halt(404) from inside the with_oneshot_privkey block would throw past the
  # delete, so this direction is safe by construction — but it is also the
  # direction a "just take it up front again" refactor breaks first, so pin it.
  it "does not consume the one-shot key on a request for an unavailable flavor" do
    login!
    grace = add_client("grace") # -> PRIV1, stashed against this client id

    expect(get("/clients/#{grace}/config/split-ws").status).to be == 404
    expect(get("/clients/#{grace}/config/bogus").status).to be == 404

    expect(get("/clients/#{grace}/config/split").body).to be(:include?, "PrivateKey = PRIV1")
  end

  # wireguard-apple's parser allows only privatekey/listenport/address/dns/mtu
  # in [Interface] and throws interfaceHasUnrecognizedKey otherwise, as does
  # wireguard-android. A ws config carries PreUp, so the scan could only ever
  # produce an import error — the refusal is not conditional on the server flag.
  it "offers no QR for a ws flavor even while wstunnel is enabled" do
    login!
    iris = add_client("iris")

    expect(get("/clients/#{iris}/qr/split-ws").status).to be == 404
    expect(get("/clients/#{iris}/qr/nope").status).to be == 404

    with_wstunnel do
      expect(get("/clients/#{iris}/qr/split-ws").status).to be == 404
      expect(get("/clients/#{iris}/qr/split-ws-nodns").status).to be == 404
      expect(get("/clients/#{iris}/qr/split").status).to be == 200
    end
  end

  # An assertion against get("/") would pass vacuously in both directions — the
  # downloads live on the client's own page and nowhere else.
  it "offers the ws downloads on a client's page only while wstunnel is enabled" do
    login!
    jade = add_client("jade")

    body = get("/clients/#{jade}").body
    expect(body).to be(:include?, "/config/split")
    expect(body.include?("/config/split-ws")).to be == false
    expect(get("/clients").body.include?("/config/")).to be == false

    with_wstunnel do
      body = get("/clients/#{jade}").body
      expect(body).to be(:include?, "/config/split-ws\"")
      expect(body).to be(:include?, "/config/split-ws-nodns")
      expect(body).to be(:include?, "Split over wstunnel, no DNS")
      # A QR only for the three flavours a phone app accepts; the ws pair
      # carry PreUp hooks the mobile apps reject.
      expect(body.scan(%r{/qr/[a-z-]+}).sort).to be == %W[/qr/full /qr/split /qr/split-nodns]
      expect(body).to be(:match?, %r{/qr/split"[^>]*rel="noopener"})
    end
  end

  # Enabled but not yet provisioned: 65-wstunnel has not written the path prefix,
  # so every ws config the page offers would dial a path the server rejects.
  it "flags a half-provisioned wstunnel on the client list" do
    login!
    add_client("kim")

    with_wstunnel("NAAF_WSTUNNEL_PATH_PREFIX" => nil) do
      body = get("/clients").body
      expect(body).to be(:include?, "65-wstunnel")
      # An error notice, not a warning: the one-shot-key notice on the client
      # page is already a warning, and two yellow notices read as one block.
      expect(body).to be(:include?, "nf-notice--error")
      kim = Naaf.db[:clients].where(name: "kim").get(:id)
      page = get("/clients/#{kim}").body
      expect(page).to be(:include?, "65-wstunnel")
      expect(page.scan("nf-notice--warn").length).to be == 1
    end

    with_wstunnel do
      expect(get("/clients").body.include?("65-wstunnel")).to be == false
    end
  end

  # wg-quick(8) derives the interface name from the .conf basename and refuses
  # anything outside [a-zA-Z0-9_=+.-]{1,15}\.conf — it exits before reading a
  # line. `<hostname>-<flavor>.conf` broke that for split-nodns on any hostname
  # at all, and would have broken split-ws-nodns worse.
  it "names every downloaded config something wg-quick will accept" do
    login!
    long = add_client("averyverylonghostname")

    Naaf.db[:clients].where(id: long).update(
      ssh_pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h"
    )
    with_wstunnel("NAAF_SSHTUNNEL_ENABLED" => "1") do
      with_host_key_file do
        names = Naaf::ConfigBuilder::FLAVORS.map do |flavor|
          res = get("/clients/#{long}/config/#{flavor}")
          expect(res.status).to be == 200
          name = res.headers["content-disposition"][/filename="([^"]+)"/, 1]
          expect(name).to be(:match?, /\A[a-zA-Z0-9_=+.-]{1,15}\.conf\z/)
          name
        end
        # Truncation must not collapse two flavors onto one filename.
        expect(names.uniq.length).to be == Naaf::ConfigBuilder::FLAVORS.length
      end
    end
  end

  it "accepts the re-apply action from the navbar form" do
    login!
    body = get("/clients").body
    res = post("/apply", "_csrf" => csrf_for(body, "/apply"))
    expect(res.status).to be == 302
    expect(res.headers["location"]).to be == "/"
  end

  it "accepts a request-specific delete and removes the client" do
    login!
    dave = add_client("dave")
    body = get("/clients/#{dave}").body
    res = post("/clients/#{dave}/delete", "_csrf" => csrf_for(body, "/clients/#{dave}/delete"))
    expect(res.status).to be == 302
    expect(Naaf.db[:clients][id: dave]).to be_nil
  end

  # --- resource management UIs: exposed ports / port forwards / DNS records ---

  it "redirects the resource pages to /login when unauthenticated" do
    %w[/access /routing /dns /tools /sites /clients/1 /exposed-ports /port-forwards /dns-records].each do |path|
      res = get(path)
      expect(res.status).to be == 302
      expect(res.headers["location"]).to be == "/login"
    end
  end

  it "exposes a port for a client and stores it, then deletes it" do
    login!
    nas = add_client("nas")
    res = post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "22", "description" => "ssh")
    expect(res.status).to be == 302
    row = Naaf.db[:exposed_ports].where(client_id: nas).first
    expect(row[:proto]).to be == "tcp"
    expect(row[:port]).to be == 22
    expect(row[:description]).to be == "ssh"

    post_form("/exposed-ports", "/exposed-ports/#{row[:id]}/delete", {})
    expect(Naaf.db[:exposed_ports][id: row[:id]]).to be_nil
  end

  it "rejects an out-of-range port and an unknown proto without writing a row" do
    login!
    nas = add_client("nas")
    post_form("/exposed-ports", "/exposed-ports", "client_id" => nas, "proto" => "tcp", "port" => "70000")
    post_form("/exposed-ports", "/exposed-ports", "client_id" => nas, "proto" => "sctp", "port" => "22")
    expect(Naaf.db[:exposed_ports].count).to be == 0
  end

  it "stores a single port as a range that starts and ends on itself" do
    login!
    nas = add_client("nas")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "22")
    row = Naaf.db[:exposed_ports].first
    expect(row[:port]).to be == 22
    expect(row[:port_end]).to be == 22
  end

  it "exposes a port range in one row and shows it on the page" do
    login!
    nas = add_client("nas")
    res = post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "8000-8100", "description" => "plex")
    expect(res.status).to be == 302
    row = Naaf.db[:exposed_ports].first
    expect(row[:port]).to be == 8000
    expect(row[:port_end]).to be == 8100
    expect(get("/access").body).to be(:include?, "8000-8100")
  end

  it "rejects a malformed or inverted range without writing a row" do
    login!
    nas = add_client("nas")
    ["8100-8000", "0-70000", "8000-", "-8000", "abc", "8000-8100-8200", "0x22", " ", "8000 - 8100"]
      .each do |port|
        post_form("/exposed-ports", "/exposed-ports",
          "client_id" => nas, "proto" => "tcp", "port" => port)
      end
    expect(Naaf.db[:exposed_ports].count).to be == 0
  end

  # The renderer would silently merge these into one interval, leaving the table
  # listing two rows that no longer describe the ruleset.
  it "refuses a range overlapping one already exposed, per protocol" do
    login!
    nas = add_client("nas")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "8000-8100")

    ["8050", "8100", "8000-8100", "7000-8000", "1-65535"].each do |port|
      res = post_form("/exposed-ports", "/exposed-ports",
        "client_id" => nas, "proto" => "tcp", "port" => port)
      expect(res.status).to be == 302
    end
    expect(Naaf.db[:exposed_ports].count).to be == 1
    expect(get("/access").body).to be(:include?, "already exposed")

    # A different protocol, and a non-overlapping neighbour, both still fit.
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "udp", "port" => "8000-8100")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "8101-8200")
    expect(Naaf.db[:exposed_ports].count).to be == 3
  end

  it "lets two clients expose the same range" do
    login!
    nas = add_client("nas")
    pi = add_client("pi")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "8000-8100")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => pi, "proto" => "tcp", "port" => "8000-8100")
    expect(Naaf.db[:exposed_ports].count).to be == 2
  end

  it "answers what can reach a client on that client's own page" do
    login!
    nas = add_client("nas")
    pi = add_client("pi")
    idle = add_client("idle")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => pi, "proto" => "udp", "port" => "53")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "22", "description" => "ssh")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "8000-8100")

    # Anchored needles: "22" as a bare substring is satisfied by any of the
    # base64 CSRF tokens the remove forms carry.
    cell = ->(body, text) { body.include?(%(<td class="nf-mono nf-mono--ink">#{text}</td>)) }

    nas_page = get("/clients/#{nas}").body
    expect(cell[nas_page, "tcp 22"]).to be == true
    expect(cell[nas_page, "tcp 8000-8100"]).to be == true
    expect(cell[nas_page, "udp 53"]).to be == false

    pi_page = get("/clients/#{pi}").body
    expect(cell[pi_page, "udp 53"]).to be == true
    expect(cell[pi_page, "tcp 22"]).to be == false

    expect(get("/clients/#{idle}").body).to be(:include?, "None. Other clients can ping idle and nothing else.")

    # The access page lists all three, each naming its client.
    access = get("/access").body
    %w[tcp\ 22 tcp\ 8000-8100 udp\ 53].each { |text| expect(cell[access, text]).to be == true }
    expect(access).to be(:include?, %(<a href="/clients/#{nas}">nas</a>))
    expect(access).to be(:include?, %(<a href="/clients/#{pi}">pi</a>))
  end

  it "says so when nothing at all is exposed" do
    login!
    add_client("nas")
    body = get("/access").body
    expect(body).to be(:include?, "No exposed services. Client-to-client traffic is fully denied.")
  end

  # The FK cascade should make this unreachable; the point of the block is that a
  # grouped view never silently drops a row, so drive it the only way there is.
  it "surfaces a port whose client is gone instead of dropping it" do
    login!
    nas = add_client("nas")
    post_form("/exposed-ports", "/exposed-ports",
      "client_id" => nas, "proto" => "tcp", "port" => "22")
    Naaf.db.run("PRAGMA foreign_keys = OFF")
    begin
      Naaf.db[:exposed_ports].update(client_id: 4242)
    ensure
      Naaf.db.run("PRAGMA foreign_keys = ON")
    end

    body = get("/access").body
    expect(body).to be(:include?, "orphaned services")
    expect(body).to be(:include?, "nf-box--plain naaf-warn")
    expect(body).to be(:include?, %(<td class="nf-mono nf-mono--ink">tcp 22</td>))
  end

  it "rejects an exposed port for an unknown client" do
    login!
    add_client("nas")
    post_form("/exposed-ports", "/exposed-ports", "client_id" => "9999", "proto" => "tcp", "port" => "22")
    expect(Naaf.db[:exposed_ports].count).to be == 0
  end

  it "adds a port forward enabled, toggles it, and deletes it" do
    login!
    nas = add_client("nas")
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "2222", "target_port" => "22")
    fwd = Naaf.db[:port_forwards].where(public_port: 2222).first
    expect(fwd[:enabled]).to be == true

    post_form("/port-forwards", "/port-forwards/#{fwd[:id]}/toggle", {})
    expect(Naaf.db[:port_forwards][id: fwd[:id]][:enabled]).to be == false

    post_form("/port-forwards", "/port-forwards/#{fwd[:id]}/delete", {})
    expect(Naaf.db[:port_forwards][id: fwd[:id]]).to be_nil
  end

  # The toggle reads the row before it writes it, to re-check the reserved-port
  # rule on the way ON. A missing row would make that read nil and the guard is
  # what keeps `row[:enabled]` from raising inside submit's redirect path.
  it "answers a toggle for a port forward that has since been removed with 404" do
    login!
    nas = add_client("nas")
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "2222", "target_port" => "22")
    fwd = Naaf.db[:port_forwards].where(public_port: 2222).first

    res = post_stale("/port-forwards", "/port-forwards/#{fwd[:id]}/toggle", :port_forwards, fwd[:id])
    expect(res.status).to be == 404
  end

  # A forward becomes a DNAT in `inet naaf` prerouting, which runs before the
  # routing decision — so a forward on a port the box answers on rewrites
  # packets addressed to the host and hands them to a client. tcp/22 takes SSH
  # away and udp/51820 stops every WireGuard handshake; together that is a
  # lockout only the provider's console recovers.
  it "refuses a port forward that would steal SSH or WireGuard from the box" do
    login!
    nas = add_client("nas")

    res = post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "22", "target_port" => "22")
    expect(Naaf.db[:port_forwards].where(public_port: 22).count).to be == 0
    expect(res.status).to be == 302
    expect(get("/access").body).to be(:include?, "SSH")

    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "udp", "public_port" => "51820", "target_port" => "51820")
    expect(Naaf.db[:port_forwards].where(public_port: 51820).count).to be == 0
    expect(get("/access").body).to be(:include?, "WireGuard")

    # Protocol-aware: neither of those ports is taken on the other protocol, and
    # refusing them would be a restriction with nothing behind it.
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "udp", "public_port" => "22", "target_port" => "22")
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "51820", "target_port" => "51820")
    expect(Naaf.db[:port_forwards].count).to be == 2
  end

  # tcp/443 is only the box's while the transport is on: with wstunnel disabled
  # nothing listens there and the forward is an ordinary one.
  it "reserves the wstunnel port only while wstunnel is enabled" do
    login!
    nas = add_client("nas")

    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "443", "target_port" => "443")
    expect(Naaf.db[:port_forwards].where(public_port: 443).count).to be == 1
    Naaf.db[:port_forwards].delete

    with_wstunnel do
      post_form("/port-forwards", "/port-forwards",
        "client_id" => nas, "proto" => "tcp", "public_port" => "443", "target_port" => "443")
      expect(Naaf.db[:port_forwards].where(public_port: 443).count).to be == 0
      expect(get("/access").body).to be(:include?, "wstunnel")
    end
  end

  # A row that predates the check — or one written straight into SQLite — must
  # not reach the kernel just because someone flipped it on.
  it "refuses to enable a disabled forward that sits on a reserved port" do
    login!
    nas = add_client("nas")
    id = Naaf.db[:port_forwards].insert(
      client_id: nas, proto: "tcp", public_port: 22, target_port: 22, enabled: false
    )

    post_form("/port-forwards", "/port-forwards/#{id}/toggle", {})
    expect(Naaf.db[:port_forwards][id: id][:enabled]).to be == false
    expect(get("/access").body).to be(:include?, "SSH")

    # Turning one OFF is always allowed, whatever port it names.
    Naaf.db[:port_forwards].where(id: id).update(enabled: true)
    post_form("/port-forwards", "/port-forwards/#{id}/toggle", {})
    expect(Naaf.db[:port_forwards][id: id][:enabled]).to be == false
  end

  it "rejects a duplicate public_port/proto forward" do
    login!
    nas = add_client("nas")
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "2222", "target_port" => "22")
    post_form("/port-forwards", "/port-forwards",
      "client_id" => nas, "proto" => "tcp", "public_port" => "2222", "target_port" => "80")
    expect(Naaf.db[:port_forwards].where(public_port: 2222).count).to be == 1
  end

  it "adds a normalized A record and rejects a non-IPv4 value" do
    login!
    post_form("/dns-records", "/dns-records", "name" => "Service.vpn", "value" => "10.8.0.10", "ttl" => "120")
    rec = Naaf.db[:dns_records].where(value: "10.8.0.10").first
    expect(rec[:name]).to be == "service.vpn"
    expect(rec[:rtype]).to be == "A"
    expect(rec[:ttl]).to be == 120

    post_form("/dns-records", "/dns-records", "name" => "bad.vpn", "value" => "not-an-ip")
    expect(Naaf.db[:dns_records].where(name: "bad.vpn").count).to be == 0
  end

  it "deletes a DNS record" do
    login!
    post_form("/dns-records", "/dns-records", "name" => "a.vpn", "value" => "10.8.0.11")
    id = Naaf.db[:dns_records].where(name: "a.vpn").get(:id)
    post_form("/dns-records", "/dns-records/#{id}/delete", {})
    expect(Naaf.db[:dns_records][id: id]).to be_nil
  end

  it "shows automatic client, gateway and apex records on the DNS page" do
    login!
    add_client("nas")
    body = get("/dns").body
    expect(body).to be(:include?, "names in .vpn")
    expect(body).to be(:include?, "nas.vpn")
    expect(body).to be(:include?, "gateway.vpn")
  end

  it "flags an auto record overridden by a static record" do
    login!
    add_client("nas")
    post_form("/dns-records", "/dns-records", "name" => "nas.vpn", "value" => "10.8.0.99")
    expect(get("/dns").body).to be(:include?, "OVERRIDDEN BY STATIC")
  end

  # Renderers::WireGuard writes the name into wg0.conf as `# <name> (<host>)`,
  # so a newline in it injects lines into the file the root helper hands to
  # `wg-quick strip` — which is also how you would steer `wg` into echoing a key
  # back out through its stderr.
  it "rejects a client name carrying a newline, and never writes it" do
    login!
    body = get("/clients").body
    post("/clients", "name" => "evil\nPrivateKey = x", "hostname" => "evil", "pubkey" => "",
      "_csrf" => csrf_for(body, "/clients"))

    expect(Naaf.db[:clients].where(hostname: "evil").count).to be == 0
  end

  it "escapes a client name on the list page" do
    login!
    add_client("bob")
    Naaf.db[:clients].where(name: "bob").update(name: "<img src=x onerror=alert(1)>")

    body = get("/clients").body
    expect(body.include?("<img src=x")).to be == false
    expect(body).to be(:include?, "&lt;img src=x")
  end

  it "rejects a client hostname that is not a DNS label" do
    login!
    body = get("/clients").body
    post("/clients", "name" => "bad", "hostname" => "bad_host!", "pubkey" => "",
      "_csrf" => csrf_for(body, "/clients"))
    expect(Naaf.db[:clients].where(hostname: "bad_host!").count).to be == 0
  end

  # --- client enable/disable toggle ---

  it "rejects a duplicate client name without writing a second row" do
    login!
    add_client("nas")
    post_form("/clients", "/clients", "name" => "nas", "hostname" => "other", "pubkey" => "")
    expect(Naaf.db[:clients].count).to be == 1
    expect(get("/clients").body).to be(:include?, "already taken")
  end

  it "toggles a client between enabled and disabled" do
    login!
    dave = add_client("dave")
    expect(Naaf.db[:clients][id: dave][:enabled]).to be == true
    post_form("/clients", "/clients/#{dave}/toggle", {})
    expect(Naaf.db[:clients][id: dave][:enabled]).to be == false
    post_form("/clients", "/clients/#{dave}/toggle", {})
    expect(Naaf.db[:clients][id: dave][:enabled]).to be == true
  end

  # Without the guard, toggle updates zero rows and redirects to a list that
  # looks exactly as it did — the admin is told nothing went wrong while the
  # client they meant to disable is still up on a different tab's copy of the
  # page. Delete has the same shape, and both must say the row is gone.
  it "answers a toggle or delete for a client that has since been removed with 404" do
    login!
    dave = add_client("dave")
    expect(post_stale("/clients", "/clients/#{dave}/toggle", :clients, dave).status).to be == 404

    erin = add_client("erin")
    expect(post_stale("/clients", "/clients/#{erin}/delete", :clients, erin).status).to be == 404
  end

  # A download is a GET, so an id typed into the address bar reaches the guard
  # directly. ConfigBuilder on a nil client raises, and error_handler flattens
  # that into a 500 "Internal error" that reads as a broken server.
  it "answers a config or QR download for an unknown client with 404" do
    login!
    expect(get("/clients/9999/config/split").status).to be == 404
    expect(get("/clients/9999/qr/split").status).to be == 404
  end

  # --- extra (split-tunnel) routes ---

  it "redirects the new pages to /login when unauthenticated" do
    %w[/extra-routes /sites /exit /settings].each do |path|
      res = get(path)
      expect(res.status).to be == 302
      expect(res.headers["location"]).to be == "/login"
    end
  end

  it "adds a global and a per-client route, normalizes the CIDR, and deletes one" do
    login!
    nas = add_client("nas")
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "192.168.9.0/24")
    post_form("/extra-routes", "/extra-routes", "client_id" => nas, "cidr" => "10.99.5.3/16")
    glob = Naaf.db[:extra_routes].where(client_id: nil).first
    perc = Naaf.db[:extra_routes].where(client_id: nas).first
    expect(glob[:cidr]).to be == "192.168.9.0/24"
    expect(perc[:cidr]).to be == "10.99.0.0/16" # host bits masked to the network

    post_form("/extra-routes", "/extra-routes/#{glob[:id]}/delete", {})
    expect(Naaf.db[:extra_routes][id: glob[:id]]).to be_nil
  end

  it "lists site networks read-only and flags a redundant extra route" do
    login!
    add_site(name: "room", cidr: "192.168.1.0/24")
    add_site(name: "off", pubkey: site_pub2, cidr: "10.20.0.0/16")
    off = Naaf.db[:sites].where(name: "off").first
    post_form("/sites", "/sites/#{off[:id]}/toggle", {})
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "192.168.1.0/24")
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "10.20.0.0/16")

    body = get("/routing").body
    room = Naaf.db[:sites].where(name: "room").first
    expect(body).to be(:include?, %(<td class="nf-mono nf-mono--ink">192.168.1.0/24</td>))
    expect(body).to be(:include?, %(<a href="/sites/#{room[:id]}">site room</a>))
    expect(body).to be(:include?, %(<a href="/sites/#{off[:id]}">site off</a>))
    expect(body).to be(:include?, "ALSO ROUTED BY SITE ROOM")
    expect(body).not.to be(:include?, "ALSO ROUTED BY SITE OFF")
    room_net = Naaf.db[:site_networks].where(cidr: "192.168.1.0/24").first
    expect(body).to be(:include?, %(<span class="nf-label nf-label--off">DISABLED</span>))
    # The read-only contract, asserted against the URL a Remove button would
    # really carry (/site_networks/ is a shape this app has never emitted, so
    # the assertion it replaces could not fail).
    expect(body).not.to be(:include?, "/networks/#{room_net[:id]}/delete")
    extra = Naaf.db[:extra_routes].where(cidr: "192.168.1.0/24").first
    expect(body).to be(:include?, "/extra-routes/#{extra[:id]}/delete")
  end

  it "rejects routes that are not valid CIDR and one for an unknown client" do
    login!
    add_client("nas")
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "not-a-network")
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "10.0.0.0") # no prefix
    post_form("/extra-routes", "/extra-routes", "client_id" => "9999", "cidr" => "192.168.9.0/24")
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "2001:db8::/32")
    expect(Naaf.db[:extra_routes].count).to be == 0
  end

  # param_cidr accepts 0.0.0.0/0 on purpose: split + a default extra route is a
  # working full tunnel (the kernel WireGuard socket is fwmark-exempt). ConfigBuilder
  # then refuses the same row for the ws flavors. Pin the form half so a future
  # "helpful" check cannot silently change split-tunnel /0.
  it "accepts a default extra route at the form" do
    login!
    post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "0.0.0.0/0")
    expect(Naaf.db[:extra_routes].select_map(:cidr)).to be == ["0.0.0.0/0"]
  end

  # --- sites (remote WireGuard servers) ---

  def site_pub = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  def site_pub2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ="

  def add_site(name: "unifi", pubkey: site_pub, host: "203.0.113.9", port: "51820",
    cidr: "192.168.1.0/24", **extra)
    fields = {
      "name" => name, "pubkey" => pubkey, "endpoint_host" => host,
      "endpoint_port" => port, "cidr" => cidr, "keepalive" => "25",
      "address" => "", "psk" => ""
    }.merge(extra.transform_keys(&:to_s))
    post_form("/sites", "/sites", fields)
  end

  it "adds a site, a second network, toggles, and deletes" do
    login!
    add_site
    site = Naaf.db[:sites].first
    expect(site[:name]).to be == "unifi"
    expect(site[:pubkey]).to be == site_pub
    expect(site[:endpoint]).to be == "203.0.113.9:51820"
    expect(site[:enabled]).to be == true
    expect(Naaf.db[:site_networks].where(site_id: site[:id]).select_map(:cidr))
      .to be == ["192.168.1.0/24"]

    post_form("/sites", "/sites/#{site[:id]}/networks", "cidr" => "10.0.0.0/16")
    expect(Naaf.db[:site_networks].where(site_id: site[:id]).select_map(:cidr).sort)
      .to be == ["10.0.0.0/16", "192.168.1.0/24"]

    post_form("/sites", "/sites/#{site[:id]}/toggle", {})
    expect(Naaf.db[:sites][id: site[:id]][:enabled]).to be == false

    net = Naaf.db[:site_networks].where(cidr: "10.0.0.0/16").first
    post_form("/sites", "/sites/#{site[:id]}/networks/#{net[:id]}/delete", {})
    expect(Naaf.db[:site_networks].where(id: net[:id]).count).to be == 0

    post_form("/sites", "/sites/#{site[:id]}/delete", {})
    expect(Naaf.db[:sites].count).to be == 0
    expect(Naaf.db[:site_networks].count).to be == 0
  end

  # Every sub-action shares one lookup at the top of the id branch, so the guard
  # has to hold for all of them: an edit, a toggle, a delete and adding a network
  # all read the site before they touch it, and an admin holding a stale page
  # must be told the site is gone rather than silently writing nothing.
  it "answers any site action for a row that has since been removed with 404" do
    login!
    ["", "/toggle", "/delete", "/networks"].each do |suffix|
      add_site
      id = Naaf.db[:sites].where(name: "unifi").get(:id)
      res = post_stale("/sites", "/sites/#{id}#{suffix}", :sites, id, "cidr" => "10.0.0.0/16")
      expect(res.status).to be == 404
    end
  end

  it "refuses a default route, a VPN-subnet overlap, IPv6, and a colliding pubkey" do
    login!
    add_client("nas", pubkey: site_pub2)
    add_site(cidr: "0.0.0.0/0")
    add_site(cidr: "10.8.0.0/24")
    add_site(cidr: "2001:db8::/32")
    add_site(pubkey: site_pub2)
    add_site(pubkey: "not-a-wireguard-key")
    expect(Naaf.db[:sites].count).to be == 0
  end

  it "refuses a site CIDR that contains the remote endpoint or overlaps another site" do
    login!
    add_site(cidr: "192.168.1.0/24")
    expect(Naaf.db[:sites].count).to be == 1
    add_site(name: "other", pubkey: site_pub2, cidr: "192.168.1.0/25")
    expect(Naaf.db[:sites].count).to be == 1
    add_site(name: "loop", pubkey: site_pub2, host: "203.0.113.9",
      cidr: "203.0.113.0/24")
    expect(Naaf.db[:sites].count).to be == 1
    # This box's own public address — would steal WAN if installed as a route.
    add_site(name: "hub", pubkey: site_pub2, host: "198.51.100.9",
      cidr: "203.0.113.0/24")
    expect(Naaf.db[:sites].count).to be == 1
  end

  it "renders the instruction banner with this box's public key" do
    login!
    add_site
    body = get("/sites/#{Naaf.db[:sites].first[:id]}").body
    expect(body).to be(:include?, "SRVPUB")
    expect(body).to be(:include?, "10.8.0.0/24")
    expect(body).to be(:include?, "on the remote side")
  end

  # The edit form folds away behind a summary, and the two hazardous
  # controls sit in the danger zone, never inside the edit form.
  it "keeps the site edit form apart from toggle and delete" do
    login!
    add_site
    id = Naaf.db[:sites].first[:id]
    body = get("/sites/#{id}").body
    edit = body[%r{<details class="naaf-more">\s*<summary>Change name.*?</details>}m]
    expect(edit).not.to be(:nil?)
    expect(edit).to be(:include?, %(action="/sites/#{id}"))
    expect(edit).to be(:include?, %(name="endpoint_host"))
    expect(edit).not.to be(:include?, %(action="/sites/#{id}/toggle"))
    expect(edit).not.to be(:include?, %(action="/sites/#{id}/delete"))
    danger = body[%r{<section class="nf-danger">.*?</section>}m]
    expect(danger).to be(:include?, %(action="/sites/#{id}/toggle"))
    expect(danger).to be(:include?, %(action="/sites/#{id}/delete"))
  end

  it "edits an existing site's endpoint, key, keepalive and masquerade" do
    login!
    add_site
    site = Naaf.db[:sites].first
    # Same pubkey: the uniqueness check must exclude this row or a no-op
    # save (and any later field-only edit) would refuse its own key.
    post_form("/sites", "/sites/#{site[:id]}", {
      "name" => "home",
      "pubkey" => site_pub,
      "endpoint_host" => "203.0.113.9",
      "endpoint_port" => "51820",
      "keepalive" => "25",
      "address" => "",
      "psk" => ""
    })
    expect(Naaf.db[:sites][id: site[:id]][:name]).to be == "home"

    post_form("/sites", "/sites/#{site[:id]}", {
      "name" => "home",
      "pubkey" => site_pub2,
      "endpoint_host" => "unifi.example.com",
      "endpoint_port" => "51821",
      "keepalive" => "15",
      "address" => "192.168.2.2",
      "psk" => site_pub,
      "masquerade" => "on"
    })
    row = Naaf.db[:sites][id: site[:id]]
    expect(row[:name]).to be == "home"
    expect(row[:pubkey]).to be == site_pub2
    expect(row[:endpoint]).to be == "unifi.example.com:51821"
    expect(row[:keepalive]).to be == 15
    expect(row[:address]).to be == "192.168.2.2"
    expect(row[:psk]).to be == site_pub
    expect(row[:masquerade]).to be == true
    expect(Naaf.db[:site_networks].where(site_id: site[:id]).select_map(:cidr))
      .to be == ["192.168.1.0/24"]
  end

  it "refuses an edit whose new endpoint sits inside an existing site network" do
    login!
    add_site(cidr: "192.168.1.0/24")
    site = Naaf.db[:sites].first
    post_form("/sites", "/sites/#{site[:id]}", {
      "name" => "unifi",
      "pubkey" => site_pub,
      "endpoint_host" => "192.168.1.1",
      "endpoint_port" => "51820",
      "keepalive" => "25",
      "address" => "",
      "psk" => ""
    })
    expect(Naaf.db[:sites][id: site[:id]][:endpoint]).to be == "203.0.113.9:51820"
  end

  it "refuses this box's own server key as a site pubkey" do
    login!
    Naaf.db[:settings].update(server_pubkey: site_pub)
    add_site
    expect(Naaf.db[:sites].count).to be == 0
  end

  it "refuses a site address inside the VPN subnet" do
    login!
    add_site(address: "10.8.0.5")
    expect(Naaf.db[:sites].count).to be == 0
  end

  it "renders an edit form for an existing site" do
    login!
    add_site
    site = Naaf.db[:sites].first
    body = get("/sites/#{site[:id]}").body
    expect(body).to be(:include?, ">Change name, key, endpoint, address or masquerade</summary>")
    expect(body).to be(:include?, %(action="/sites/#{site[:id]}"))
    expect(body).to be(:include?, %(value="#{site_pub}"))
  end

  # --- settings editor ---

  def save_settings(**over)
    fields = {
      "endpoint_host" => "", "endpoint_v4" => "203.0.113.9", "endpoint_v6" => "",
      "dns_upstream" => "9.9.9.9", "dns_domain" => "lan", "mtu" => "1400",
      "wan_interface" => "ens3"
    }.merge(over.transform_keys(&:to_s))
    post_form("/settings", "/settings", fields)
  end

  it "saves editable settings, and a client config then uses the new endpoint host" do
    login!
    save_settings("endpoint_host" => "sg.example.com")
    s = Naaf.settings
    expect(s[:endpoint_host]).to be == "sg.example.com"
    expect(s[:endpoint_v4]).to be == "203.0.113.9"
    expect(s[:dns_upstream]).to be == "9.9.9.9"
    expect(s[:dns_domain]).to be == "lan"
    expect(s[:mtu]).to be == 1400
    expect(s[:wan_interface]).to be == "ens3"

    nas = add_client("nas")
    conf = Naaf::ConfigBuilder.new(Naaf.db, Naaf.db[:clients][id: nas]).render("split")
    expect(conf).to be(:include?, "Endpoint = sg.example.com:51820")
  end

  it "rejects an out-of-range MTU or a bad IP without changing any setting" do
    login!
    save_settings("mtu" => "50")
    expect(Naaf.settings[:mtu]).to be == 1420
    expect(Naaf.settings[:endpoint_v4]).to be == "203.0.113.5" # unchanged whole-hog

    save_settings("endpoint_v4" => "not-an-ip")
    expect(Naaf.settings[:endpoint_v4]).to be == "203.0.113.5"
  end

  # endpoint_v6 is rendered into a client config as [addr]:port, so whatever is
  # stored is dialled verbatim by every phone that imports one. Normalizing on
  # the way in means the config carries one spelling of the address and the
  # settings page shows the same one back.
  it "stores an IPv6 endpoint in its canonical form" do
    login!
    save_settings("endpoint_v6" => "  2001:0DB8:0000:0000:0000:0000:0000:0005  ")
    expect(Naaf.settings[:endpoint_v6]).to be == "2001:db8::5"
    expect(get("/settings").body).to be(:include?, %(value="2001:db8::5"))
  end

  # An IPv4 literal parses perfectly well — it is only the wrong family — and
  # would be bracketed into "[203.0.113.9]:51820", which no client can dial.
  it "refuses an IPv4 literal or a typo in the IPv6 endpoint field" do
    login!
    save_settings("endpoint_v6" => "2001:db8::5")

    ["203.0.113.9", "2001:db8::zz", "not-an-address"].each do |bad|
      save_settings("endpoint_v6" => bad)
      expect(Naaf.settings[:endpoint_v6]).to be == "2001:db8::5"
      expect(get("/settings").body).to be(:include?, "Must be an IPv6 address.")
    end
  end

  # Dropping the AAAA endpoint has to be possible from the form: leaving it set
  # after the address is gone hands out configs pointing at nothing.
  it "clears the IPv6 endpoint when the field is left blank" do
    login!
    save_settings("endpoint_v6" => "2001:db8::5")
    save_settings("endpoint_v6" => "")
    expect(Naaf.settings[:endpoint_v6]).to be_nil
  end

  it "does not let the read-only subnet be written through the settings form" do
    login!
    save_settings("wg_subnet" => "10.9.0.0/24")
    expect(Naaf.settings[:wg_subnet]).to be == "10.8.0.0/24"
  end

  it "reports backups as disabled when they are off" do
    login!
    body = get("/settings").body
    expect(body).to be(:include?, "backups")
    expect(body).to be(:include?, %(<span class="nf-label nf-label--warn">DISABLED</span>)) # test/helper.rb sets NAAF_BACKUP_ENABLED=0
  end

  it "names the newest snapshot on the settings page once one exists" do
    login!
    Dir.mktmpdir("naaf-app-backup-") do |dir|
      prev_enabled = ENV["NAAF_BACKUP_ENABLED"]
      prev_dir = ENV["NAAF_BACKUP_DIR"]
      ENV["NAAF_BACKUP_ENABLED"] = "1"
      ENV["NAAF_BACKUP_DIR"] = dir
      begin
        body = get("/settings").body
        expect(body).to be(:include?, "None yet.")

        Naaf::Backup.new(Naaf.db, dir: dir, keep: 3).run!(now: Time.utc(2026, 1, 1, 12))
        expect(get("/settings").body).to be(:include?, "naaf-20260101T120000Z.db")
      ensure
        ENV["NAAF_BACKUP_ENABLED"] = prev_enabled
        ENV["NAAF_BACKUP_DIR"] = prev_dir
      end
    end
  end

  # The snapshot holds server_privkey and admin_pw_hash. There must be no route
  # that serves it, and no link inviting one to be added.
  it "offers no way to download a snapshot through the admin UI" do
    login!
    body = get("/settings").body
    expect(body).not.to be(:match?, %r{href="[^"]*backup}i)
    expect(get("/settings/backups").status).to be == 404
  end

  it "changes the admin password and swaps which password logs in" do
    login!
    post_form("/settings", "/settings/password", "password" => "newsecret123")
    @cookie = nil
    body = get("/login").body
    old = post("/login", "password" => "secret", "_csrf" => csrf_for(body, "/login"))
    expect(old.headers["location"]).to be == "/login"
    body = get("/login").body
    new = post("/login", "password" => "newsecret123", "_csrf" => csrf_for(body, "/login"))
    expect(new.headers["location"]).to be == "/"
  end

  it "rejects a too-short admin password and keeps the old one" do
    login!
    post_form("/settings", "/settings/password", "password" => "short")
    @cookie = nil
    body = get("/login").body
    res = post("/login", "password" => "secret", "_csrf" => csrf_for(body, "/login"))
    expect(res.headers["location"]).to be == "/"
  end

  describe "the troubleshoot page" do
    def flow(params)
      get("/troubleshoot/flow?" + URI.encode_www_form(params))
    end

    def hx_flow(params)
      res = mr.get("/troubleshoot/flow?" + URI.encode_www_form(params),
        cookie_env.merge("HTTP_HX_REQUEST" => "true"))
      remember_cookie(res)
      res
    end

    it "is behind the session like every other page" do
      expect(get("/tools").headers["location"]).to be == "/login"
      expect(get("/troubleshoot/flow?src=10.8.0.2&dst=10.8.0.3&proto=tcp&dport=22")
        .headers["location"]).to be == "/login"
    end

    it "renders the flow tester with no result until one is asked for" do
      login!
      body = get("/tools").body
      expect(body).to be(:include?, "check a path")
      expect(body).to be(:include?, %(hx-get="/troubleshoot/flow"))
      expect(body).not.to be(:include?, "REACHABLE")
      expect(body).not.to be(:include?, "BLOCKED")
    end

    it "answers a blocked flow, and the same flow once the port is exposed" do
      login!
      nas = add_client("nas")
      add_client("pi")
      params = {"src" => "10.8.0.3", "dst" => "10.8.0.2", "proto" => "tcp", "dport" => "22"}

      body = flow(params).body
      expect(body).to be(:include?, "BLOCKED")
      expect(body).to be(:include?, "counter drop")

      post_form("/exposed-ports", "/exposed-ports",
        "client_id" => nas, "proto" => "tcp", "port" => "22")
      body = flow(params).body
      expect(body).to be(:include?, "REACHABLE")
      expect(body).to be(:include?, "@vpn_tcp_allow")
    end

    # GET and no CSRF token: it is a pure read, so it must be bookmarkable.
    it "renders the whole page without htmx and the bare fragment with it" do
      login!
      add_client("nas")
      add_client("pi")
      params = {"src" => "10.8.0.3", "dst" => "10.8.0.2", "proto" => "tcp", "dport" => "22"}

      whole = flow(params).body
      expect(whole).to be(:include?, "<nav")
      expect(whole).to be(:include?, "BLOCKED")

      fragment = hx_flow(params).body
      expect(fragment).to be(:include?, "BLOCKED")
      expect(fragment).not.to be(:include?, "<nav")
      expect(fragment).not.to be(:include?, "<!DOCTYPE")
    end

    it "names which address was wrong instead of failing the request" do
      login!
      body = flow("src" => "nonsense", "dst" => "10.8.0.2", "proto" => "tcp", "dport" => "22").body
      expect(body).to be(:include?, "Source must be an IPv4 address")

      body = flow("src" => "10.8.0.2", "dst" => "10.8.0.3", "proto" => "sctp", "dport" => "22").body
      expect(body).to be(:include?, "tcp, udp or icmp")
    end

    it "does not need a port for ICMP" do
      login!
      add_client("nas")
      add_client("pi")
      body = flow("src" => "10.8.0.3", "dst" => "10.8.0.2", "proto" => "icmp", "dport" => "").body
      expect(body).to be(:include?, "REACHABLE")
      expect(body).to be(:include?, "echo-request accept")
    end

    it "does not apply, because it writes nothing" do
      login!
      add_client("nas")
      expect(Naaf::App.reconciler.applies).to be == 1
      flow("src" => "10.8.0.2", "dst" => "8.8.8.8", "proto" => "tcp", "dport" => "443")
      expect(Naaf::App.reconciler.applies).to be == 1
    end
  end

  # The one place this process spawns anything. Every example here asserts
  # against a stubbed Diagnostics, so the suite never puts a packet on the wire
  # and never depends on which of the three binaries the host happens to have.
  describe "the diagnostics tools" do
    def stub_diagnostics!
      @spawned = []
      spawned = @spawned
      original = Naaf::Diagnostics.method(:run)
      Naaf::Diagnostics.define_singleton_method(:run) do |tool, argv|
        spawned << [tool, argv]
        Naaf::Diagnostics::Result.new(argv: [tool.to_s, *argv], output: "STUB OUTPUT",
          status: nil, seconds: 0.1, timed_out: false, unavailable: false)
      end
      original
    end

    def with_stub
      original = stub_diagnostics!
      yield
    ensure
      Naaf::Diagnostics.define_singleton_method(:run, original)
    end

    def diag(tool, params)
      post_form("/troubleshoot", "/troubleshoot/#{tool}", params)
    end

    it "is behind the session and behind CSRF" do
      expect(post("/troubleshoot/ping", "host" => "1.1.1.1").headers["location"]).to be == "/login"
      login!
      with_stub do
        # check_csrf! runs before any route body, so the tool never starts. The
        # 500 is this application's existing answer to an invalid token
        # everywhere, not something these routes decide.
        res = post("/troubleshoot/ping", "host" => "1.1.1.1")
        expect(res.status).to be == 500
        expect(@spawned).to be(:empty?)
      end
    end

    it "runs ping and renders its output" do
      login!
      with_stub do
        body = diag("ping", "host" => "192.168.1.1").body
        expect(@spawned).to be == [[:ping, ["-n", "-c", "3", "-W", "2", "-w", "8", "192.168.1.1"]]]
        expect(body).to be(:include?, "STUB OUTPUT")
      end
    end

    it "runs traceroute with one probe per hop" do
      login!
      with_stub do
        diag("traceroute", "host" => "1.1.1.1")
        expect(@spawned.first.first).to be == :traceroute
        expect(@spawned.first.last).to be(:include?, "-q")
      end
    end

    # The URL is assembled here from the validated parts, never taken as a
    # string: the parts are what were checked.
    it "composes the curl URL server-side, per scheme" do
      login!
      with_stub do
        diag("curl", "host" => "10.8.0.2", "scheme" => "tcp", "port" => "443")
        expect(@spawned.first.last.last).to be == "telnet://10.8.0.2:443"

        @spawned.clear
        diag("curl", "host" => "10.8.0.2", "scheme" => "https", "port" => "", "path" => "/health")
        expect(@spawned.first.last.last).to be == "https://10.8.0.2:443/health"
      end
    end

    # Anchored whitelists, and the FIRST character matters: a host that begins
    # with a dash would otherwise reach the child as an argv flag.
    it "refuses a host that could become an argv flag, and never spawns" do
      login!
      with_stub do
        last = nil
        ["-o/tmp/x", "1.1.1.1 --output /tmp/x", "a;b", "~root"].each do |host|
          last = diag("ping", "host" => host)
        end
        expect(@spawned).to be(:empty?)
        expect(last.body).to be(:include?, "hostname or an IPv4 address")
        expect(diag("ping", "host" => "").body).to be(:include?, "Host is required")
      end
    end

    it "refuses a scheme and a path outside their whitelists" do
      login!
      with_stub do
        diag("curl", "host" => "h", "scheme" => "file", "port" => "80")
        diag("curl", "host" => "h", "scheme" => "http", "port" => "80", "path" => "no-leading-slash")
        diag("curl", "host" => "h", "scheme" => "http", "port" => "80", "path" => "/a b")
        expect(@spawned).to be(:empty?)
      end
    end

    # A GET of 169.254.169.254 is how a cloud instance's credentials leave it.
    # ping and traceroute cannot carry a body, so they are not refused.
    it "refuses the cloud metadata range for curl only" do
      login!
      with_stub do
        res = diag("curl", "host" => "169.254.169.254", "scheme" => "http", "port" => "80")
        expect(@spawned).to be(:empty?)
        expect(res.body).to be(:include?, "cloud metadata range")

        diag("ping", "host" => "169.254.169.254")
        expect(@spawned.first.first).to be == :ping
      end
    end

    it "swaps a bare fragment for htmx and a whole page without it" do
      login!
      with_stub do
        body = get("/tools").body
        token = csrf_for(body, "/troubleshoot/ping")
        res = mr.post("/troubleshoot/ping",
          cookie_env.merge(:params => {"host" => "1.1.1.1", "_csrf" => token},
            "HTTP_HX_REQUEST" => "true"))
        expect(res.body).to be(:include?, "STUB OUTPUT")
        expect(res.body).not.to be(:include?, "<nav")
      end
    end

    it "does not apply, because it writes nothing" do
      login!
      with_stub do
        diag("ping", "host" => "1.1.1.1")
        expect(Naaf::App.reconciler.applies).to be == 0
      end
    end

    it "404s every tool, and hides the panels, when diagnostics are off" do
      login!
      # Lift the tokens while the forms still exist: they are bound to the path
      # and the session, not to a particular render, so the 404 below is the
      # route refusing and not the CSRF check firing first.
      body = get("/tools").body
      tokens = %w[ping traceroute curl]
        .to_h { |tool| [tool, csrf_for(body, "/troubleshoot/#{tool}")] }
      expect(tokens.values).not.to be(:include?, nil)

      prev = ENV["NAAF_DIAG_ENABLED"]
      ENV["NAAF_DIAG_ENABLED"] = "0"
      Naaf::Config.reset!
      begin
        page = get("/tools").body
        expect(page).not.to be(:include?, "/troubleshoot/ping")
        # The flow tester reads the database only, so it stays either way.
        expect(page).to be(:include?, "check a path")

        tokens.each do |tool, token|
          res = post("/troubleshoot/#{tool}", "host" => "1.1.1.1", "_csrf" => token)
          expect(res.status).to be == 404
        end
      ensure
        ENV["NAAF_DIAG_ENABLED"] = prev
        Naaf::Config.reset!
      end
    end

    it "reports a missing binary as a sentence rather than a 500" do
      login!
      original = Naaf::Diagnostics.method(:resolve)
      Naaf::Diagnostics.define_singleton_method(:resolve) { |_tool| nil }
      begin
        body = diag("traceroute", "host" => "1.1.1.1").body
        expect(body).to be(:include?, "not installed on this box")
        expect(body).to be(:include?, "./deploy.sh")
      ensure
        Naaf::Diagnostics.define_singleton_method(:resolve, original)
      end
    end

    it "shows all four headings on the page" do
      login!
      body = get("/tools").body
      ["Ping", "Traceroute", "Curl", "check a path"].each do |heading|
        expect(body).to be(:include?, heading)
      end
    end
  end

  describe "conditional DNS forwarding" do
    def forward(**over)
      post_form("/dns-records", "/dns-forwarders",
        {"suffix" => "example.com", "server" => "9.9.9.9", "port" => "53"}.merge(over))
    end

    def site_with_dns(**over)
      add_site(**{"dns_server" => "192.168.1.53", "dns_port" => "53",
                  "dns_domains" => "roomkoetje.be"}.merge(over))
    end

    it "adds a manual forwarder, shows it, and deletes it" do
      login!
      forward(notes: "quad9")
      row = Naaf.db[:dns_forwarders].first
      expect(row[:suffix]).to be == "example.com"
      expect(row[:server]).to be == "9.9.9.9"
      expect(row[:port]).to be == 53
      expect(row[:site_id]).to be_nil

      body = get("/dns").body
      expect(body).to be(:include?, "forwarding")
      expect(body).to be(:include?, %(<td class="nf-mono nf-mono--ink">*.example.com</td>))
      expect(body).to be(:include?, "/dns-forwarders/#{row[:id]}/delete")

      post_form("/dns-records", "/dns-forwarders/#{row[:id]}/delete", {})
      expect(Naaf.db[:dns_forwarders].count).to be == 0
    end

    it "normalizes a leading star, a trailing dot and the case" do
      login!
      forward(suffix: "*.Example.COM.")
      expect(Naaf.db[:dns_forwarders].first[:suffix]).to be == "example.com"
    end

    it "defaults the port to 53 when the field is blank" do
      login!
      forward(port: "")
      expect(Naaf.db[:dns_forwarders].first[:port]).to be == 53
    end

    # A single label would capture an entire TLD, and ".com" is not what anyone
    # means when they type it into that box.
    it "refuses a bare top-level domain" do
      login!
      res = forward(suffix: "com")
      expect(res.headers["location"]).to be == "/dns"
      expect(Naaf.db[:dns_forwarders].count).to be == 0
      expect(get("/dns").body).to be(:include?, "at least two labels")
    end

    it "refuses a name inside the internal zone, which this resolver answers" do
      login!
      forward(suffix: "nas.vpn")
      expect(Naaf.db[:dns_forwarders].count).to be == 0
      expect(get("/dns").body).to be(:include?, "inside the internal zone")
    end

    it "refuses 0.0.0.0 and this resolver's own listening address" do
      login!
      forward(server: "0.0.0.0")
      forward(suffix: "b.example.com", server: "10.8.0.1")
      forward(suffix: "c.example.com", server: "127.0.0.1")
      expect(Naaf.db[:dns_forwarders].count).to be == 0
      expect(get("/dns").body).to be(:include?, "loop back to itself")
    end

    # Port-sensitive on purpose: 127.0.0.1:5335 is a legitimate local recursor.
    it "allows the loopback on a port this resolver is not listening on" do
      login!
      forward(server: "127.0.0.1", port: "5335")
      expect(Naaf.db[:dns_forwarders].count).to be == 1
    end

    it "names the owner when a suffix is already forwarded" do
      login!
      forward
      forward(server: "1.1.1.1")
      expect(Naaf.db[:dns_forwarders].count).to be == 1
      body = get("/dns").body
      expect(body).to be(:include?, "already forwarded to 9.9.9.9 by a global rule")
      expect(body).not.to be(:include?, "That entry already exists")
    end

    # The clash a SQL `exclude(site_id: x)` cannot see: `site_id != x` is NULL,
    # and therefore false, for exactly the global rows. Without the Ruby
    # comparison this reaches the UNIQUE constraint and reports the generic
    # message instead of naming the owner.
    it "names a global rule when a site tries to claim its suffix" do
      login!
      forward(suffix: "roomkoetje.be")
      res = site_with_dns
      expect(res.headers["location"]).to be == "/sites"
      expect(Naaf.db[:sites].count).to be == 0
      expect(get("/sites").body).to be(:include?, "already forwarded to 9.9.9.9 by a global rule")
    end

    it "names the site when a manual rule tries to claim its suffix" do
      login!
      site_with_dns(name: "room")
      forward(suffix: "roomkoetje.be")
      expect(Naaf.db[:dns_forwarders].count).to be == 1
      expect(get("/dns").body).to be(:include?, "by site room")
    end

    it "creates a site with a resolver and lists it read-only on the DNS page" do
      login!
      site_with_dns(name: "room")
      row = Naaf.db[:dns_forwarders].first
      site = Naaf.db[:sites].first
      expect(row[:site_id]).to be == site[:id]
      expect(row[:server]).to be == "192.168.1.53"

      body = get("/dns").body
      expect(body).to be(:include?, "site room")
      expect(body).not.to be(:include?, "/dns-forwarders/#{row[:id]}/delete")
    end

    # Not a check that can be forgotten: the delete route filters on
    # site_id IS NULL, so a site-owned row is a no-op there BY QUERY.
    it "will not delete a site-owned row through the DNS page" do
      login!
      site_with_dns
      row = Naaf.db[:dns_forwarders].first
      post_form("/dns-records", "/dns-forwarders/#{row[:id]}/delete", {})
      expect(Naaf.db[:dns_forwarders].count).to be == 1
    end

    it "removes one of a site's domains from the site page" do
      login!
      site_with_dns(dns_domains: "roomkoetje.be\nkoetje.local")
      expect(Naaf.db[:dns_forwarders].count).to be == 2
      site = Naaf.db[:sites].first
      row = Naaf.db[:dns_forwarders].where(suffix: "koetje.local").first

      body = get("/sites/#{site[:id]}").body
      expect(body).to be(:include?, %(<td class="nf-mono nf-mono--ink">*.koetje.local</td>))
      post_form("/sites", "/sites/#{site[:id]}/forwarders/#{row[:id]}/delete", {})
      expect(Naaf.db[:dns_forwarders].map { |f| f[:suffix] }).to be == ["roomkoetje.be"]
    end

    it "adds a domain to an existing site and leaves the others alone" do
      login!
      site_with_dns
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}", {
        "name" => "unifi", "pubkey" => site_pub, "endpoint_host" => "203.0.113.9",
        "endpoint_port" => "51820", "keepalive" => "25", "address" => "", "psk" => "",
        "dns_server" => "192.168.1.53", "dns_port" => "53", "dns_domains" => "koetje.local"
      })
      expect(Naaf.db[:dns_forwarders].map { |f| f[:suffix] }.sort)
        .to be == ["koetje.local", "roomkoetje.be"]
    end

    it "repoints every one of a site's domains when its resolver changes" do
      login!
      site_with_dns(dns_domains: "roomkoetje.be\nkoetje.local")
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}", {
        "name" => "unifi", "pubkey" => site_pub, "endpoint_host" => "203.0.113.9",
        "endpoint_port" => "51820", "keepalive" => "25", "address" => "", "psk" => "",
        "dns_server" => "192.168.1.99", "dns_port" => "5353", "dns_domains" => ""
      })
      expect(Naaf.db[:dns_forwarders].map { |f| f[:server] }.uniq).to be == ["192.168.1.99"]
      expect(Naaf.db[:dns_forwarders].map { |f| f[:port] }.uniq).to be == [5353]
    end

    # Those are the only CIDRs Routes.desired installs a proto-158 route for, so
    # anything else is configured-but-unreachable.
    it "refuses a site resolver outside that site's own networks" do
      login!
      res = site_with_dns(dns_server: "10.20.0.53")
      expect(res.headers["location"]).to be == "/sites"
      expect(Naaf.db[:sites].count).to be == 0
      expect(get("/sites").body).to be(:include?, "so the hub has no route to it")
    end

    # server and port are denormalized onto the forwarder rows, so a resolver
    # with no domain has nowhere to live and would vanish without a word.
    it "refuses a site resolver with no domains" do
      login!
      site_with_dns(dns_domains: "")
      expect(Naaf.db[:sites].count).to be == 0
      expect(get("/sites").body).to be(:include?, "at least one domain")
    end

    it "refuses to clear a resolver that still has domains" do
      login!
      site_with_dns
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}", {
        "name" => "unifi", "pubkey" => site_pub, "endpoint_host" => "203.0.113.9",
        "endpoint_port" => "51820", "keepalive" => "25", "address" => "", "psk" => "",
        "dns_server" => "", "dns_port" => "53", "dns_domains" => ""
      })
      expect(Naaf.db[:dns_forwarders].count).to be == 1
      expect(get("/sites").body).to be(:include?, "before clearing its DNS server")
    end

    # An edit form that carries no DNS fields at all must read as "leave this
    # alone", or every unrelated save would refuse.
    it "leaves the resolver alone when the form carries no DNS fields" do
      login!
      site_with_dns
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}", {
        "name" => "renamed", "pubkey" => site_pub, "endpoint_host" => "203.0.113.9",
        "endpoint_port" => "51820", "keepalive" => "25", "address" => "", "psk" => ""
      })
      expect(Naaf.db[:sites].first[:name]).to be == "renamed"
      expect(Naaf.db[:dns_forwarders].count).to be == 1
    end

    it "refuses to delete the last network that reaches a resolver" do
      login!
      site_with_dns
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}/networks", "cidr" => "10.30.0.0/16")
      spare = Naaf.db[:site_networks].where(cidr: "10.30.0.0/16").first
      home = Naaf.db[:site_networks].where(cidr: "192.168.1.0/24").first

      # The network that does not contain the resolver goes without argument.
      post_form("/sites", "/sites/#{site[:id]}/networks/#{spare[:id]}/delete", {})
      expect(Naaf.db[:site_networks].where(id: spare[:id]).count).to be == 0

      post_form("/sites", "/sites/#{site[:id]}/networks/#{home[:id]}/delete", {})
      expect(Naaf.db[:site_networks].where(id: home[:id]).count).to be == 1
      expect(get("/sites").body).to be(:include?, "only reachable via 192.168.1.0/24")
    end

    it "cascades a site's forwarders away when the site is deleted" do
      login!
      site_with_dns
      site = Naaf.db[:sites].first
      post_form("/sites", "/sites/#{site[:id]}/delete", {})
      expect(Naaf.db[:dns_forwarders].count).to be == 0
    end

    it "runs apply! so the resolver picks the rule up on the next query" do
      login!
      expect(Naaf::App.reconciler.applies).to be == 0
      forward
      expect(Naaf::App.reconciler.applies).to be == 1
    end
  end

  # submit runs apply! after a successful write. StubReconciler is a no-op
  # helper, so without counting the call a route that forgot apply! would
  # still look green.
  describe "apply! after a mutation" do
    def applies = Naaf::App.reconciler.applies

    it "runs apply! after adding, toggling and deleting a client" do
      login!
      expect(applies).to be == 0
      dave = add_client("dave")
      expect(applies).to be == 1
      post_form("/clients", "/clients/#{dave}/toggle", {})
      expect(applies).to be == 2
      post_form("/clients", "/clients/#{dave}/delete", {})
      expect(applies).to be == 3
    end

    it "runs apply! from the navbar re-apply form" do
      login!
      body = get("/clients").body
      post("/apply", "_csrf" => csrf_for(body, "/apply"))
      expect(applies).to be == 1
    end

    it "runs apply! after ports, forwards, dns, extra-routes, sites and settings" do
      login!
      nas = add_client("nas")
      expect(applies).to be == 1
      post_form("/exposed-ports", "/exposed-ports",
        "client_id" => nas, "proto" => "tcp", "port" => "443")
      post_form("/port-forwards", "/port-forwards",
        "client_id" => nas, "proto" => "tcp", "public_port" => "8443", "target_port" => "443")
      post_form("/dns-records", "/dns-records", "name" => "wiki.vpn", "value" => "10.8.0.2")
      post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "192.168.9.0/24")
      add_site
      save_settings
      expect(applies).to be == 7
    end

    it "does not apply on a validation failure" do
      login!
      post_form("/extra-routes", "/extra-routes", "client_id" => "", "cidr" => "not-a-network")
      expect(applies).to be == 0
      expect(Naaf.db[:extra_routes].count).to be == 0
    end

    it "does not apply on a password change" do
      login!
      post_form("/settings", "/settings/password", "password" => "newsecret123")
      expect(applies).to be == 0
    end
  end

  describe "internet exit" do
    def exit_pub = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCQ="
    def exit_priv = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDQ="

    def add_exit(name: "Internet exit", pubkey: exit_pub, privkey: exit_priv,
      host: "engage.cloudflareclient.com", port: "2408", address: "172.16.0.2", **extra)
      fields = {
        "name" => name, "pubkey" => pubkey, "privkey" => privkey,
        "endpoint_host" => host, "endpoint_port" => port,
        "address" => address, "keepalive" => "25", "mtu" => "1280", "psk" => ""
      }.merge(extra.transform_keys(&:to_s))
      post_form("/exit", "/exit", fields)
    end

    def stub_warp
      original = Naaf::Warp.method(:register)
      Naaf::Warp.define_singleton_method(:register) do |_key|
        Naaf::Warp::Result.new(
          pubkey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0KeGh6gWfdRcDsY=",
          endpoint: "engage.cloudflareclient.com:2408",
          address: "172.16.0.2"
        )
      end
      yield
    ensure
      Naaf::Warp.define_singleton_method(:register) { |*a, **k, &b| original.call(*a, **k, &b) }
    end

    it "renders the empty state with the WARP button and the manual form" do
      login!
      body = get("/routing").body
      expect(body).to be(:include?, "internet exit")
      expect(body).to be(:include?, "Register with Cloudflare WARP")
      expect(body).to be(:include?, %(action="/exit/warp"))
      expect(body).to be(:include?, %(action="/exit"))
      expect(body).to be(:include?, "Full-tunnel clients leave through this peer")
    end

    it "adds a manual exit, refuses a second insert, toggles and deletes with apply!" do
      login!
      expect(Naaf::App.reconciler.applies).to be == 0
      add_exit
      expect(Naaf.db[:exits].count).to be == 1
      row = Naaf.db[:exits].first
      expect(row[:privkey]).to be == exit_priv
      expect(row[:pubkey]).to be == exit_pub
      expect(row[:provider]).to be == "manual"
      expect(Naaf::App.reconciler.applies).to be == 1

      body = get("/routing").body
      expect(body.include?(exit_priv)).to be == false
      expect(body.include?('name="privkey"')).to be == false

      add_exit(pubkey: site_pub2, privkey: site_pub)
      expect(Naaf.db[:exits].count).to be == 1

      post_form("/exit", "/exit/#{row[:id]}/toggle", {})
      expect(Naaf.db[:exits][id: row[:id]][:enabled]).to be == false
      post_form("/exit", "/exit/#{row[:id]}/delete", {})
      expect(Naaf.db[:exits].count).to be == 0
      expect(Naaf::App.reconciler.applies).to be == 3
    end

    it "registers with WARP, persists the privkey, and never puts it in the body" do
      login!
      stub_warp do
        post_form("/exit", "/exit/warp", {})
      end
      row = Naaf.db[:exits].first
      expect(row.nil?).to be == false
      expect(row[:provider]).to be == "warp"
      expect(row[:privkey]).to be == "PRIV1"
      expect(row[:pubkey]).to be == "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0KeGh6gWfdRcDsY="
      expect(row[:address]).to be == "172.16.0.2"
      body = get("/routing").body
      expect(body.include?("PRIV1")).to be == false
      expect(body).to be(:include?, "warp")
      expect(body.include?("TOKEN")).to be == false
    end

    it "refuses a client or site that reuses the exit pubkey" do
      login!
      add_exit
      add_client("nas", pubkey: exit_pub)
      expect(Naaf.db[:clients].where(name: "nas").count).to be == 0
      add_site(pubkey: exit_pub)
      expect(Naaf.db[:sites].count).to be == 0
    end

    it "refuses an exit address inside a site network, and the converse" do
      login!
      add_site(cidr: "172.16.0.0/24")
      expect(Naaf.db[:sites].count).to be == 1
      add_exit(address: "172.16.0.2")
      expect(Naaf.db[:exits].count).to be == 0

      post_form("/sites", "/sites/#{Naaf.db[:sites].first[:id]}/delete", {})
      add_exit(address: "172.16.0.2")
      expect(Naaf.db[:exits].count).to be == 1
      add_site(name: "overlap", pubkey: site_pub2, cidr: "172.16.0.0/24")
      expect(Naaf.db[:sites].where(name: "overlap").count).to be == 0
    end

    # Tunnel-in-tunnel: the exit is a VPN client, dialled at its wg_ip.
    def client_ip(id) = Naaf.db[:clients][id: id][:wg_ip]

    def add_vpn_exit(ip, **extra)
      add_exit(host: ip, port: "51821", address: "10.99.0.2", **extra)
    end

    it "refuses an exit endpoint on the VPN subnet unless an enabled client has it" do
      login!
      add_vpn_exit("10.8.0.1")
      expect(Naaf.db[:exits].count).to be == 0
      expect(get("/routing").body).to be(:include?, "this box&#39;s own VPN address")

      add_vpn_exit("10.8.0.77")
      expect(Naaf.db[:exits].count).to be == 0
      expect(get("/routing").body).to be(:include?, "no enabled client has that address")

      id = add_client("brainrot")
      Naaf.db[:clients].where(id: id).update(enabled: false)
      add_vpn_exit(client_ip(id))
      expect(Naaf.db[:exits].count).to be == 0

      Naaf.db[:clients].where(id: id).update(enabled: true)
      add_vpn_exit(client_ip(id))
      expect(Naaf.db[:exits].first[:endpoint]).to be == "#{client_ip(id)}:51821"
      body = get("/routing").body
      expect(body).to be(:include?, %(Reached through client <a href="/clients/#{id}">brainrot</a>))
    end

    it "caps the MTU of an exit reached through the VPN at wg0's minus 60" do
      login!
      ip = client_ip(add_client("brainrot"))
      add_vpn_exit(ip, mtu: "1361")
      expect(Naaf.db[:exits].count).to be == 0
      expect(get("/routing").body).to be(:include?, "at most 1360")
      add_vpn_exit(ip, mtu: "1360")
      expect(Naaf.db[:exits].first[:mtu]).to be == 1360
    end

    it "leaves the MTU of a public exit endpoint alone" do
      login!
      add_exit(mtu: "1400")
      expect(Naaf.db[:exits].first[:mtu]).to be == 1400
      expect(get("/routing").body).not.to be(:include?, "Reached through VPN client")
    end

    it "refuses to enable an exit whose client was disabled while it was off" do
      login!
      id = add_client("brainrot")
      add_vpn_exit(client_ip(id))
      exit_id = Naaf.db[:exits].first[:id]
      post_form("/exit", "/exit/#{exit_id}/toggle", {})
      expect(Naaf.db[:exits][id: exit_id][:enabled]).to be == false

      post_form("/clients", "/clients/#{id}/toggle", {})
      expect(Naaf.db[:clients][id: id][:enabled]).to be == false
      post_form("/exit", "/exit/#{exit_id}/toggle", {})
      expect(Naaf.db[:exits][id: exit_id][:enabled]).to be == false
      expect(get("/routing").body).to be(:include?, "no enabled client has that address")
    end

    it "will not delete the client carrying the exit, nor disable it under an enabled exit" do
      login!
      id = add_client("brainrot")
      # The client page drops its Delete button while the client carries the
      # exit, so lift the token first: the route must refuse on its own.
      delete_token = csrf_for(get("/clients/#{id}").body, "/clients/#{id}/delete")
      add_vpn_exit(client_ip(id))
      exit_id = Naaf.db[:exits].first[:id]
      applies = Naaf::App.reconciler.applies

      post_form("/clients", "/clients/#{id}/toggle", {})
      expect(Naaf.db[:clients][id: id][:enabled]).to be == true
      expect(get("/clients").body).to be(:include?, "Disable the exit first")
      post("/clients/#{id}/delete", "_csrf" => delete_token)
      expect(Naaf.db[:clients][id: id].nil?).to be == false
      expect(get("/clients").body).to be(:include?, "Repoint or delete the exit first")
      expect(Naaf::App.reconciler.applies).to be == applies

      # A disabled exit frees the client to be disabled, but not deleted: IPAM
      # would hand the address to a machine the exit dials when re-enabled.
      post_form("/exit", "/exit/#{exit_id}/toggle", {})
      post_form("/clients", "/clients/#{id}/toggle", {})
      expect(Naaf.db[:clients][id: id][:enabled]).to be == false
      post("/clients/#{id}/delete", "_csrf" => delete_token)
      expect(Naaf.db[:clients][id: id].nil?).to be == false

      post_form("/exit", "/exit/#{exit_id}/delete", {})
      post_form("/clients", "/clients/#{id}/delete", {})
      expect(Naaf.db[:clients][id: id].nil?).to be == true
    end

    it "answers an exit action for a row that has since been removed with 404" do
      login!
      ["", "/toggle", "/delete"].each do |suffix|
        add_exit
        id = Naaf.db[:exits].first[:id]
        res = post_stale("/exit", "/exit/#{id}#{suffix}", :exits, id, {
          "name" => "Internet exit", "pubkey" => exit_pub,
          "endpoint_host" => "engage.cloudflareclient.com", "endpoint_port" => "2408",
          "address" => "172.16.0.2", "keepalive" => "25", "mtu" => "1280", "psk" => ""
        })
        expect(res.status).to be == 404
      end
    end
  end

  it "shows ssh buttons only when the SSH tunnel flag is on" do
    login!
    id = add_client("sshbtn")
    expect(get("/clients/#{id}").body.include?("/config/split-ssh")).to be == false
    expect(get("/clients").body.include?("/config/split-ssh")).to be == false
    with_sshtunnel do
      body = get("/clients/#{id}").body
      expect(body).to be(:include?, "/config/split-ssh")
      expect(body).to be(:include?, "Split over SSH, no DNS")
      expect(get("/clients").body.include?("/config/split-ssh")).to be == false
    end
  end

  it "offers split-ssh when the SSH flag is on and wstunnel is off" do
    login!
    id = add_client("sshonly")
    ENV["NAAF_SSHTUNNEL_ENABLED"] = "1"
    body = get("/clients/#{id}").body
    expect(body).to be(:include?, "/config/split-ssh")
    expect(body.include?("SSH tunnel is enabled but wstunnel is not")).to be == false
    expect(body).to be(:include?, "Without wg-quick")
    expect(body).to be(:include?, "udp2tcp --udp-listen 127.0.0.1:51820 --tcp-forward 127.0.0.1:18443")
    expect(body).to be(:include?, "127.0.0.1:18443:127.0.0.1:41222")
    expect(body.include?("PrivateKey")).to be == false
  ensure
    ENV.delete("NAAF_SSHTUNNEL_ENABLED")
  end

  it "saves and revokes a client SSH public key from the detail page" do
    login!
    id = add_client("sshkey")
    with_sshtunnel do
      body = get("/clients/#{id}").body
      expect(body).to be(:include?, "SSH tunnel key")
      expect(body).to be(:include?, "Save SSH key")
      post_form("/clients", "/clients/#{id}/ssh-key",
        "ssh_pubkey" => "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h laptop")
      expect(Naaf.db[:clients][id: id][:ssh_pubkey]).to be ==
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h"
      expect(get("/clients/#{id}").body).to be(:include?,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h")
      post_form("/clients", "/clients/#{id}/ssh-key", "ssh_pubkey" => "")
      expect(Naaf.db[:clients][id: id][:ssh_pubkey]).to be_nil
    end
  end

  it "refuses an SSH public key that carries authorized_keys options" do
    login!
    id = add_client("sshbad")
    post_form("/clients", "/clients/#{id}/ssh-key",
      "ssh_pubkey" => "command=\"/bin/bash\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h")
    expect(Naaf.db[:clients][id: id][:ssh_pubkey]).to be_nil
    expect(get("/clients/#{id}").body).to be(:include?, "OpenSSH public key")
  end

  it "refuses an ssh config while the flag is off, and without a pasted key" do
    login!
    id = add_client("sshdl")
    expect(get("/clients/#{id}/config/split-ssh").status).to be == 404
    with_sshtunnel do
      expect(get("/clients/#{id}/config/split-ssh").status).to be == 500
      Naaf.db[:clients].where(id: id).update(
        ssh_pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h"
      )
      expect(get("/clients/#{id}/config/split-ssh").status).to be == 200
      expect(get("/clients/#{id}/qr/split-ssh").status).to be == 404
    end
  end

  # wireguard-apple and wireguard-android reject PreUp, same as the ws flavors.
  # The refusal is not conditional on the server flag.
  it "offers no QR for a split-ssh flavor even while the SSH tunnel is enabled" do
    login!
    id = add_client("sshqr")
    Naaf.db[:clients].where(id: id).update(
      ssh_pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGvvLtcoN0YIB69BGdiBK8hGy9RqUCILP4IZot6JH2/h"
    )

    expect(get("/clients/#{id}/qr/split-ssh").status).to be == 404
    expect(get("/clients/#{id}/qr/split-ssh-nodns").status).to be == 404

    with_sshtunnel do
      expect(get("/clients/#{id}/qr/split-ssh").status).to be == 404
      expect(get("/clients/#{id}/qr/split-ssh-nodns").status).to be == 404
      expect(get("/clients/#{id}/qr/split").status).to be == 200
      body = get("/clients/#{id}").body
      expect(body).to be(:include?, "/config/split-ssh")
      expect(body).to be(:include?, "/config/split-ssh-nodns")
      expect(body.scan(%r{/qr/[a-z-]+}).sort).to be == %W[/qr/full /qr/split /qr/split-nodns]
      expect(body.include?("/qr/split-ssh")).to be == false
    end
  end
end
