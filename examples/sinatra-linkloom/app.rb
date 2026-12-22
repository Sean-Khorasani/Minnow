#!/usr/bin/env ruby
# frozen_string_literal: true

# Linkloom — Sinatra + SQLite link shortener and click analytics sample.
#
# Minnow is the front door (:8087); it serves the static
# dashboard and proxies both /api/* and short links (/r/*) to this Ruby app
# on 127.0.0.1:4003.
#
#   ruby examples/sinatra-linkloom/app.rb          # backend on :4003
#   PORT=4100 ruby examples/sinatra-linkloom/app.rb

require "fileutils"
require "json"
require "securerandom"
require "sinatra/base"
require "sqlite3"
require "time"
require "uri"

module Linkloom
  ROOT = File.expand_path(__dir__)
  DB_PATH = ENV.fetch("LINKLOOM_DB", File.join(ROOT, "data", "links.db"))
  SLUG_RE = /\A[a-z0-9][a-z0-9_-]{1,31}\z/
  SLUG_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz"
  MAX_URL = 2048

  SCHEMA = <<~SQL
    CREATE TABLE IF NOT EXISTS links (
      id               INTEGER PRIMARY KEY AUTOINCREMENT,
      slug             TEXT NOT NULL UNIQUE COLLATE NOCASE,
      url              TEXT NOT NULL,
      title            TEXT NOT NULL,
      click_count      INTEGER NOT NULL DEFAULT 0 CHECK(click_count >= 0),
      created_at       TEXT NOT NULL,
      updated_at       TEXT NOT NULL,
      last_clicked_at  TEXT
    );
    CREATE TABLE IF NOT EXISTS visits (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      link_id     INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
      clicked_at  TEXT NOT NULL,
      source      TEXT NOT NULL DEFAULT 'Direct',
      referer     TEXT,
      user_agent  TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_visits_link ON visits(link_id, id DESC);
    CREATE INDEX IF NOT EXISTS idx_visits_time ON visits(clicked_at);
  SQL

  SEED_LINKS = [
    ["ruby-docs", "https://www.ruby-lang.org/en/documentation/", "Ruby documentation",
     [[5 * 86_400 + 3600, "Direct"], [2 * 86_400 + 7200, "news.ycombinator.com"], [3600, "github.com"]]],
    ["sqlite-wal", "https://sqlite.org/wal.html", "SQLite write-ahead logging",
     [[4 * 86_400 + 500, "Direct"], [86_400 + 1800, "news.ycombinator.com"]]],
    ["fastapi", "https://fastapi.tiangolo.com/", "FastAPI documentation",
     [[3 * 86_400 + 9000, "google.com"], [900, "github.com"], [300, "Direct"]]],
    ["rfc9110", "https://www.rfc-editor.org/rfc/rfc9110.html", "RFC 9110 · HTTP semantics",
     [[6 * 86_400 + 600, "Direct"], [2 * 86_400 + 4000, "developer.mozilla.org"], [1200, "Direct"]]]
  ].freeze

  module_function

  def utcnow(time = Time.now.utc)
    time.utc.strftime("%Y-%m-%dT%H:%M:%SZ")
  end

  def open_db
    FileUtils.mkdir_p(File.dirname(DB_PATH))
    db = SQLite3::Database.new(DB_PATH)
    db.results_as_hash = true
    db.busy_timeout = 5000
    db.execute("PRAGMA foreign_keys = ON")
    db
  end

  def with_db
    db = open_db
    begin
      yield db
    ensure
      db.close
    end
  end

  def init_db!
    with_db do |db|
      db.execute("PRAGMA journal_mode = WAL")
      db.execute_batch(SCHEMA)
      next unless db.get_first_value("SELECT COUNT(*) FROM links").to_i.zero?

      now = Time.now.utc
      db.execute("BEGIN IMMEDIATE")
      SEED_LINKS.each do |slug, url, title, clicks|
        stamp = utcnow(now - (7 * 86_400))
        db.execute(
          "INSERT INTO links (slug, url, title, click_count, created_at, updated_at, last_clicked_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)",
          [slug, url, title, clicks.length, stamp, stamp, nil]
        )
        link_id = db.last_insert_row_id
        clicks.each do |offset, source|
          at = now - offset
          referer = source == "Direct" ? nil : "https://#{source}/"
          db.execute(
            "INSERT INTO visits (link_id, clicked_at, source, referer, user_agent) VALUES (?, ?, ?, ?, ?)",
            [link_id, utcnow(at), source, referer, "SeedDemo/1.0"]
          )
          db.execute(
            "UPDATE links SET last_clicked_at = ?, updated_at = ? WHERE id = ?",
            [utcnow(at), utcnow(at), link_id]
          )
        end
      end
      db.execute("COMMIT")
    end
  end
end

class LinkloomApp < Sinatra::Base
  set :host_authorization, { permitted_hosts: [] }
  set :logging, false
  set :show_exceptions, false
  set :raise_errors, false
  set :dump_errors, false
  set :static, false
  set :public_folder, File.join(Linkloom::ROOT, "public")

  helpers do
    def utcnow(time = Time.now.utc)
      Linkloom.utcnow(time)
    end

    def with_db(&block)
      Linkloom.with_db(&block)
    end

    def json_headers
      {
        "Content-Type" => "application/json; charset=utf-8",
        "Cache-Control" => "no-store"
      }
    end

    def fail!(code, message, extra = {})
      halt code, json_headers, JSON.generate({ error: message }.merge(extra))
    end

    # WEBrick's Rack input (Rackup::Stream::Reader) is a forward-only
    # reader without #rewind, so read exactly once with a hard cap.
    def parse_body!
      raw = request.body.read(1_048_577).to_s
      fail!(413, "Request body is too large") if raw.bytesize > 1_048_576
      fail!(400, "Request body must be JSON") if raw.strip.empty?
      data = JSON.parse(raw)
      fail!(400, "JSON body must be an object") unless data.is_a?(Hash)
      data
    rescue JSON::ParserError
      fail!(400, "Invalid JSON body")
    end

    def normalize_url(raw)
      value = raw.to_s.strip
      fail!(422, "URL is required") if value.empty?
      fail!(422, "URL is too long (max #{Linkloom::MAX_URL} characters)") if value.length > Linkloom::MAX_URL
      value = "https://#{value}" unless value.match?(/\A[a-z][a-z0-9+.-]*:/i)
      uri = URI.parse(value)
      unless %w[http https].include?(uri.scheme&.downcase)
        fail!(422, "URL must use http:// or https://")
      end
      fail!(422, "URL must include a host name") if uri.host.nil? || uri.host.empty?

      uri.scheme = uri.scheme.downcase
      uri.host = uri.host.downcase
      uri.to_s
    rescue URI::InvalidURIError
      fail!(422, "That does not look like a valid URL")
    end

    def fallback_title(url)
      uri = URI.parse(url)
      host = uri.host.to_s.sub(/\Awww\./, "")
      path = uri.path.to_s
      title = path.empty? || path == "/" ? host : "#{host}#{path}"
      title[0, 80]
    rescue URI::InvalidURIError
      "Untitled link"
    end

    def normalize_title(raw, url)
      title = raw.to_s.strip.gsub(/\s+/, " ")
      fail!(422, "Title is too long (max 80 characters)") if title.length > 80
      title.empty? ? fallback_title(url) : title
    end

    def validate_slug!(raw)
      slug = raw.to_s.strip.downcase
      unless slug.match?(Linkloom::SLUG_RE)
        fail!(422, "Slug must be 2-32 chars: a-z, 0-9, dash or underscore, starting with a letter or digit")
      end
      slug
    end

    def generate_slug(db)
      12.times do
        slug = Array.new(6) { Linkloom::SLUG_ALPHABET[SecureRandom.random_number(Linkloom::SLUG_ALPHABET.length)] }.join
        return slug unless db.get_first_value("SELECT 1 FROM links WHERE slug = ? COLLATE NOCASE", [slug])
      end
      fail!(500, "Could not allocate a unique slug")
    end

    def link_json(row)
      {
        id: row["id"],
        slug: row["slug"],
        url: row["url"],
        title: row["title"],
        click_count: row["click_count"],
        clicks_7d: row["clicks_7d"] || 0,
        short_path: "/r/#{row['slug']}",
        created_at: row["created_at"],
        updated_at: row["updated_at"],
        last_clicked_at: row["last_clicked_at"]
      }
    end

    def find_link!(db, id)
      row = db.get_first_row("SELECT * FROM links WHERE id = ?", [id])
      fail!(404, "Link #{id} not found") unless row
      row
    end

    def conflict_message(db, slug, exclude_id = nil)
      sql = "SELECT id FROM links WHERE slug = ? COLLATE NOCASE"
      params = [slug]
      if exclude_id
        sql += " AND id != ?"
        params << exclude_id
      end
      db.get_first_value(sql, params) ? "Slug '#{slug}' is already in use" : nil
    end

    def source_from_referer(referer)
      return "Direct" if referer.to_s.strip.empty?

      host = URI.parse(referer).host
      return "Direct" if host.to_s.empty?

      host.downcase.sub(/\Awww\./, "")[0, 80]
    rescue URI::InvalidURIError
      "Direct"
    end
  end

  before do
    if request.path_info.start_with?("/api/")
      headers "Cache-Control" => "no-store"
      content_type "application/json; charset=utf-8"
    end
  end

  # ---------- API: health & stats -----------------------------------------

  get "/api/health" do
    payload = with_db do |db|
      links = db.get_first_value("SELECT COUNT(*) FROM links").to_i
      clicks = db.get_first_value("SELECT COALESCE(SUM(click_count), 0) FROM links").to_i
      {
        status: "ok",
        engine: "sinatra",
        sinatra: Sinatra::VERSION,
        ruby: RUBY_VERSION,
        db: "sqlite",
        links: links,
        clicks: clicks,
        time: utcnow
      }
    end
    JSON.generate(payload)
  end

  get "/api/stats" do
    now = Time.now.utc
    cutoff_7d = utcnow(now - 7 * 86_400)
    cutoff_30d = utcnow(now - 30 * 86_400)

    payload = with_db do |db|
      totals = db.get_first_row(
        "SELECT COUNT(*) AS links, COALESCE(SUM(click_count), 0) AS clicks,
                COALESCE(SUM(CASE WHEN click_count > 0 THEN 1 ELSE 0 END), 0) AS active
         FROM links"
      )
      clicks_7d = db.get_first_value("SELECT COUNT(*) FROM visits WHERE clicked_at >= ?", [cutoff_7d]).to_i
      clicks_30d = db.get_first_value("SELECT COUNT(*) FROM visits WHERE clicked_at >= ?", [cutoff_30d]).to_i

      start_day = now - 6 * 86_400
      grouped = {}
      db.execute(
        "SELECT substr(clicked_at, 1, 10) AS day, COUNT(*) AS n
         FROM visits WHERE clicked_at >= ? GROUP BY day",
        [utcnow(Time.utc(start_day.year, start_day.month, start_day.day))]
      ).each { |row| grouped[row["day"]] = row["n"].to_i }

      series = (0..6).map do |offset|
        day = start_day + offset * 86_400
        key = day.strftime("%Y-%m-%d")
        { date: key, label: day.strftime("%a"), clicks: grouped.fetch(key, 0) }
      end

      top = db.execute(
        "SELECT id, slug, title, url, click_count, last_clicked_at
         FROM links WHERE click_count > 0 ORDER BY click_count DESC, id ASC LIMIT 4"
      ).map do |row|
        {
          id: row["id"], slug: row["slug"], title: row["title"], url: row["url"],
          click_count: row["click_count"], short_path: "/r/#{row['slug']}",
          last_clicked_at: row["last_clicked_at"]
        }
      end

      links = totals["links"].to_i
      {
        total_links: links,
        total_clicks: totals["clicks"].to_i,
        active_links: totals["active"].to_i,
        clicks_7d: clicks_7d,
        clicks_30d: clicks_30d,
        avg_clicks: links.zero? ? 0.0 : (totals["clicks"].to_f / links).round(1),
        series: series,
        top_links: top,
        generated_at: utcnow
      }
    end
    JSON.generate(payload)
  end

  # ---------- API: links CRUD ---------------------------------------------

  get "/api/links" do
    q = params["q"].to_s.strip
    cutoff_7d = utcnow(Time.now.utc - 7 * 86_400)
    rows = with_db do |db|
      sql = <<~SQL
        SELECT l.*,
               (SELECT COUNT(*) FROM visits v WHERE v.link_id = l.id AND v.clicked_at >= ?) AS clicks_7d
        FROM links l
      SQL
      args = [cutoff_7d]
      unless q.empty?
        like = "%#{q.gsub(/[\\%_]/) { |m| "\\#{m}" }}%"
        sql += " WHERE l.title LIKE ? ESCAPE '\\' COLLATE NOCASE OR l.slug LIKE ? ESCAPE '\\' COLLATE NOCASE OR l.url LIKE ? ESCAPE '\\' COLLATE NOCASE"
        args.concat([like, like, like])
      end
      sql += " ORDER BY l.created_at DESC, l.id DESC"
      db.execute(sql, args)
    end
    JSON.generate(links: rows.map { |row| link_json(row) }, total: rows.length)
  end

  post "/api/links" do
    data = parse_body!
    url = normalize_url(data["url"])
    title = normalize_title(data["title"], url)

    payload = with_db do |db|
      slug = if data["slug"].to_s.strip.empty?
               generate_slug(db)
             else
               validate_slug!(data["slug"])
             end
      if (message = conflict_message(db, slug))
        fail!(409, message, field: "slug")
      end
      stamp = utcnow
      db.execute(
        "INSERT INTO links (slug, url, title, click_count, created_at, updated_at, last_clicked_at)
         VALUES (?, ?, ?, 0, ?, ?, NULL)",
        [slug, url, title, stamp, stamp]
      )
      link_json(find_link!(db, db.last_insert_row_id))
    end
    status 201
    headers "Location" => "/api/links/#{payload[:id]}"
    JSON.generate(payload)
  rescue SQLite3::ConstraintException
    fail!(409, "That slug or URL conflicts with an existing link")
  end

  patch "/api/links/:id" do
    id = params[:id].to_i
    data = parse_body!
    payload = with_db do |db|
      existing = find_link!(db, id)
      sets = []
      args = []

      if data.key?("url")
        url = normalize_url(data["url"])
        sets << "url = ?"
        args << url
        if !data.key?("title") && existing["title"] == fallback_title(existing["url"])
          sets << "title = ?"
          args << fallback_title(url)
        end
      end
      if data.key?("title")
        sets << "title = ?"
        args << normalize_title(data["title"], data.key?("url") ? normalize_url(data["url"]) : existing["url"])
      end
      if data.key?("slug")
        slug = validate_slug!(data["slug"])
        if (message = conflict_message(db, slug, id))
          fail!(409, message, field: "slug")
        end
        sets << "slug = ?"
        args << slug
      end

      fail!(422, "Provide at least one of url, title or slug") if sets.empty?

      sets << "updated_at = ?"
      args << utcnow
      args << id
      db.execute("UPDATE links SET #{sets.join(', ')} WHERE id = ?", args)
      link_json(find_link!(db, id))
    end
    JSON.generate(payload)
  rescue SQLite3::ConstraintException
    fail!(409, "That slug is already in use")
  end

  delete "/api/links/:id" do
    id = params[:id].to_i
    with_db do |db|
      db.execute("DELETE FROM links WHERE id = ?", [id])
      fail!(404, "Link #{id} not found") if db.changes.zero?
    end
    status 204
    body ""
  end

  get "/api/links/:id/visits" do
    id = params[:id].to_i
    limit = params["limit"].to_i
    limit = 12 if limit <= 0
    limit = 100 if limit > 100
    visits = with_db do |db|
      find_link!(db, id)
      db.execute(
        "SELECT id, clicked_at, source, referer, user_agent
         FROM visits WHERE link_id = ? ORDER BY id DESC LIMIT ?",
        [id, limit]
      ).map do |row|
        {
          id: row["id"], clicked_at: row["clicked_at"], source: row["source"],
          referer: row["referer"]
        }
      end
    end
    JSON.generate(visits: visits)
  end

  get "/api/visits" do
    limit = params["limit"].to_i
    limit = 12 if limit <= 0
    limit = 100 if limit > 100
    visits = with_db do |db|
      db.execute(
        "SELECT v.id, v.link_id, v.clicked_at, v.source, v.referer,
                l.slug, l.title
         FROM visits v JOIN links l ON l.id = v.link_id
         ORDER BY v.id DESC LIMIT ?",
        [limit]
      ).map do |row|
        {
          id: row["id"], link_id: row["link_id"], slug: row["slug"], title: row["title"],
          clicked_at: row["clicked_at"], source: row["source"], short_path: "/r/#{row['slug']}"
        }
      end
    end
    JSON.generate(visits: visits)
  end

  # Unknown /api routes return JSON instead of Sinatra's HTML 404.
  %w[get post put patch delete].each do |verb|
    send(verb, "/api/*") { fail!(404, "API endpoint not found") }
  end

  # ---------- short link redirect + click tracking ------------------------

  get "/r/:slug" do
    slug = params[:slug].to_s.downcase
    target = nil
    now = utcnow
    referer = request.referer.to_s.strip[0, 255]
    source = source_from_referer(referer)
    agent = request.user_agent.to_s.strip[0, 200]

    with_db do |db|
      db.execute("BEGIN IMMEDIATE")
      row = db.get_first_row("SELECT id, url FROM links WHERE slug = ? COLLATE NOCASE", [slug])
      if row
        db.execute(
          "INSERT INTO visits (link_id, clicked_at, source, referer, user_agent) VALUES (?, ?, ?, ?, ?)",
          [row["id"], now, source, referer.empty? ? nil : referer, agent.empty? ? nil : agent]
        )
        db.execute(
          "UPDATE links SET click_count = click_count + 1, last_clicked_at = ?, updated_at = ? WHERE id = ?",
          [now, now, row["id"]]
        )
        db.execute("COMMIT")
        target = row["url"]
      else
        db.execute("ROLLBACK")
      end
    end

    if target
      headers "Cache-Control" => "no-store", "Referrer-Policy" => "no-referrer"
      redirect target, 302
    else
      content_type "text/html; charset=utf-8"
      status 404
      <<~HTML
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Short link not found · Linkloom</title>
        <style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0c0716;color:#f5efff;font:15px/1.6 system-ui,sans-serif}
        main{max-width:420px;padding:32px;text-align:center}h1{font-size:52px;margin:0;background:linear-gradient(120deg,#c4b5fd,#fb7185);-webkit-background-clip:text;color:transparent}
        a{color:#c4b5fd}</style></head><body><main><h1>404</h1>
        <p>No short link matches <code>/#{slug.gsub(/[^a-z0-9_-]/i, '')}</code>.</p>
        <p><a href="/">← Back to Linkloom</a></p></main></body></html>
      HTML
    end
  end

  get "/*" do
    content_type "text/html; charset=utf-8"
    status 404
    "<!doctype html><meta charset=\"utf-8\"><title>Not found</title><p>Not found. <a href=\"/\">Back to Linkloom</a></p>"
  end

  error do
    err = env["sinatra.error"]
    content_type "application/json; charset=utf-8"
    status 500
    JSON.generate(error: "Internal server error", detail: err&.message.to_s[0, 300])
  end

  def self.run_server!
    Linkloom.init_db!
    set :server, :webrick
    set :bind, ENV.fetch("BIND", "127.0.0.1")
    set :port, ENV.fetch("PORT", "4003").to_i
    run!
  end
end

LinkloomApp.run_server! if __FILE__ == $PROGRAM_NAME
