/*
 * cgi-retro — a Web 1.0 style bulletin board & server-info app, written as a
 * classic CGI/1.1 front controller in C using raw write(2)/read(2) syscalls.
 *
 * Served by fcgiwrap over a unix-domain FastCGI socket, fronted by the
 * Minnow.  Every request hits this one binary; it dispatches
 * on the request path (PATH_INFO / REQUEST_URI) the way old cgi-bin scripts
 * did with a front controller.
 *
 * Endpoints:
 *   /            retro home page (table layout, hit counter, links)
 *   /env         dump of the CGI environment the server handed us
 *   /time        server clock
 *   /counter     file-backed hit counter (append-only log, line count)
 *   /post        accept a board message (POST) and append it to a log file
 *   /board       list posted messages (newest first)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ buffer */
typedef struct { char *p; size_t len, cap; } Buf;

static void buf_reserve(Buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + extra) cap *= 2;
    char *np = realloc(b->p, cap);
    if (!np) _exit(1);
    b->p = np; b->cap = cap;
}
static void buf_add(Buf *b, const void *src, size_t n) {
    buf_reserve(b, n);
    memcpy(b->p + b->len, src, n);
    b->len += n;
}
static void buf_str(Buf *b, const char *s) { buf_add(b, s, strlen(s)); }
static void buf_fmt(Buf *b, const char *fmt, ...) __attribute__((format(printf,2,3)));
static void buf_fmt(Buf *b, const char *fmt, ...) {
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof(tmp)) { buf_add(b, tmp, (size_t)n); return; }
    char *big = malloc((size_t)n + 1);
    if (!big) return;
    va_start(ap, fmt);
    vsnprintf(big, (size_t)n + 1, fmt, ap);
    va_end(ap);
    buf_add(b, big, (size_t)n);
    free(big);
}

/* ------------------------------------------------------------- cgi plumbing */
static const char *data_dir(void) {
    const char *d = getenv("MF_DATA_DIR");
    return d && *d ? d : "/tmp/cgi-retro-data";
}

/* Join data_dir() with a file name into a static buffer. */
static const char *data_dir_file(const char *name) {
    static char path[1024];
    snprintf(path, sizeof(path), "%s/%s", data_dir(), name);
    return path;
}

/* Read the whole request body (fd 0) up to content_length bytes. */
static char *read_body(size_t content_length, size_t *out_len) {
    if (!content_length) { *out_len = 0; return NULL; }
    char *body = malloc(content_length + 1);
    if (!body) { *out_len = 0; return NULL; }
    size_t got = 0;
    while (got < content_length) {
        ssize_t n = read(0, body + got, content_length - got);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
        got += (size_t)n;
    }
    body[got] = 0;
    *out_len = got;
    return body;
}

/* Percent-decode in place (for form bodies and path info). */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static void url_decode(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (r[0] == '%' && hexval(r[1]) >= 0 && hexval(r[2]) >= 0) {
            *w++ = (char)((hexval(r[1]) << 4) | hexval(r[2]));
            r += 3;
        } else if (r[0] == '+') {
            *w++ = ' ';
            r++;
        } else {
            *w++ = *r++;
        }
    }
    *w = 0;
}

/* HTML-escape a NUL-terminated string into a fresh buffer. */
static char *escape(const char *s) {
    size_t n = strlen(s);
    char *out = malloc(n * 6 + 1);
    char *w;
    if (!out) return NULL;
    w = out;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '<') { memcpy(w, "&lt;", 4); w += 4; }
        else if (c == '>') { memcpy(w, "&gt;", 4); w += 4; }
        else if (c == '&') { memcpy(w, "&amp;", 5); w += 5; }
        else if (c == '"') { memcpy(w, "&quot;", 6); w += 6; }
        else if (c == '\'') { memcpy(w, "&#39;", 5); w += 5; }
        else *w++ = (char)c;
    }
    *w = 0;
    return out;
}

/* ------------------------------------------------------------- data store */
static void ensure_data_dir(void) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "mkdir -p '%s' 2>/dev/null", data_dir());
    if (system(cmd) != 0) { /* ignore; writes will fail softly */ }
}

static long count_lines(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    long lines = 0;
    char buf[4096];
    ssize_t n;
    int in_nl = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < n; i++)
            if (buf[i] == '\n') { lines++; in_nl = 1; }
    }
    if (n < 0) lines = 0;
    (void)in_nl;
    close(fd);
    return lines;
}

static void append_line(const char *path, const char *line, size_t len) {
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return;
    /* best-effort single write; O_APPEND makes small writes atomic enough */
    ssize_t ignored = write(fd, line, len);
    (void)ignored;
    close(fd);
}

/* timestamp "YYYY-mm-dd HH:MM:SS" in local time, no libc tz fuss */
static void timestamp(char out[32]) {
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(out, 32, "%Y-%m-%d %H:%M:%S", &tm);
}

/* ------------------------------------------------------------ response out */
static void write_all_fd(int fd, const void *buf, size_t len) {
    const char *p = buf;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n <= 0) { if (n < 0 && errno == EINTR) continue; return; }
        p += n; len -= (size_t)n;
    }
}

/* Emit a complete CGI response (CRLF headers, per CGI/1.1 spec). */
static void respond(const char *status, const char *ctype,
                    const char *body, size_t blen) {
    Buf out = {NULL, 0, 0};
    char hdr[320];
    int n = snprintf(hdr, sizeof(hdr),
                     "Status: %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, ctype, blen);
    if (n < 0) _exit(1);
    buf_add(&out, hdr, (size_t)n);
    if (blen && body) buf_add(&out, body, blen);
    write_all_fd(1, out.p ? out.p : "", out.len);
    free(out.p);
}

/* ---------------------------------------------------------------- request */
#define MF_PATH_CAP 512

static const char *getenv_or(const char *name, const char *fallback) {
    const char *v = getenv(name);
    return (v && *v) ? v : fallback;
}

typedef struct {
    const char *method;
    const char *uri;
    const char *query;
    size_t content_length;
    const char *content_type;
    char path[MF_PATH_CAP];
} Request;

static void parse_path(Request *r) {
    const char *q = strchr(r->uri, '?');
    size_t n = q ? (size_t)(q - r->uri) : strlen(r->uri);
    if (n >= sizeof(r->path)) n = sizeof(r->path) - 1;
    memcpy(r->path, r->uri, n);
    r->path[n] = 0;
    url_decode(r->path);
    /* collapse a single trailing slash (keep root "/") */
    size_t len = strlen(r->path);
    if (len > 1 && r->path[len - 1] == '/') r->path[len - 1] = 0;
}

/* ------------------------------------------------------------- form input */
typedef struct { char name[64]; char value[512]; } Field;

static int parse_form(const char *body, size_t blen, Field *fields, int max) {
    int count = 0;
    size_t i = 0;
    while (i < blen && count < max) {
        const char *amp = memchr(body + i, '&', blen - i);
        size_t seg_end = amp ? (size_t)(amp - body) : blen;
        const char *eq = memchr(body + i, '=', seg_end - i);
        if (eq) {
            size_t nlen = (size_t)(eq - (body + i));
            size_t vlen = seg_end - (size_t)(eq - body) - 1;
            if (nlen >= sizeof(fields[count].name)) nlen = sizeof(fields[count].name) - 1;
            if (vlen >= sizeof(fields[count].value)) vlen = sizeof(fields[count].value) - 1;
            memcpy(fields[count].name, body + i, nlen);
            fields[count].name[nlen] = 0;
            url_decode(fields[count].name); /* names may be encoded too */
            memcpy(fields[count].value, body + i + nlen + 1, vlen);
            fields[count].value[vlen] = 0;
            url_decode(fields[count].value);
            count++;
        }
        if (!amp) break;
        i = seg_end + 1;
    }
    return count;
}

static const char *form_value(const Field *fields, int count, const char *want) {
    static char empty[1] = {0};
    for (int i = 0; i < count; i++)
        if (!strcmp(fields[i].name, want)) return fields[i].value;
    (void)empty;
    return "";
}

/* ------------------------------------------------------------------ pages */
static void nav(Buf *b, const char *active) {
    const char *links[] = {"/", "/board", "/counter", "/env", "/time", NULL};
    const char *labels[] = {"HOME", "GUESTBOOK", "HIT COUNTER", "ENV", "CLOCK", NULL};
    buf_str(b, "<center><table cellpadding=\"2\" cellspacing=\"0\" border=\"1\" "
               "bordercolor=\"#00ff00\"><tr>");
    for (int i = 0; links[i]; i++) {
        int on = !strcmp(active, links[i]);
        buf_fmt(b, "<td%s><a href=\"%s\"><b>%s</b></a></td>",
                on ? " bgcolor=\"#00ff00\"" : "", links[i], labels[i]);
    }
    buf_str(b, "</tr></table></center>");
}

static void page_head(Buf *b, const char *title) {
    buf_fmt(b,
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
        "<HTML><HEAD><TITLE>%s :: cgi-retro</TITLE></HEAD>\n"
        "<BODY BGCOLOR=\"#000000\" TEXT=\"#00ff00\" LINK=\"#00ffff\" "
        "VLINK=\"#ff00ff\" ALINK=\"#ffff00\" "
        "STYLE=\"font-family:'Courier New',Courier,monospace;\">\n"
        "<CENTER><H1><BLINK>&#9608;</BLINK> CGI-RETRO <BLINK>&#9608;</BLINK></H1>"
        "<FONT SIZE=\"2\"><I>a Web 1.0 bulletin board, served by fcgiwrap "
        "through Minnow</I></FONT></CENTER><HR>\n",
        title);
    nav(b, title);
    buf_str(b, "<BR>\n");
}

static void page_foot(Buf *b) {
    char ts[32];
    timestamp(ts);
    buf_fmt(b,
        "<HR><CENTER><FONT SIZE=\"1\">"
        "Best viewed at 800x600 in Netscape Navigator 3.0 &middot; "
        "Page generated %s by a single C binary using raw write(2)<BR>"
        "<MARQUEE scrollamount=\"6\">&#9733; You are visitor No. %s "
        "&#9733; Sign the guestbook! &#9733; This page is under "
        "construction forever &#9733;</MARQUEE></FONT></CENTER>\n"
        "</BODY></HTML>\n",
        ts, "000137");
}

static void counter_digits(Buf *b, long n) {
    char text[32];
    snprintf(text, sizeof(text), "%08ld", n < 0 ? 0 : n);
    buf_str(b, "<TABLE BORDER=1 CELLPADDING=6 CELLSPACING=2 BORDERCOLOR=\"#00ff00\"><TR>");
    for (size_t i = 0; text[i]; i++)
        buf_fmt(b, "<TD BGCOLOR=\"#001100\"><FONT SIZE=\"6\"><B>%c</B></FONT></TD>", text[i]);
    buf_str(b, "</TR></TABLE>");
}

static void render_home(Buf *b) {
    long hits = count_lines(data_dir_file("hits.log"));
    page_head(b, "HOME");
    buf_str(b,
        "<CENTER><H2><U>WELCOME, netizen!</U></H2></CENTER>\n"
        "<P>This is a classic Common Gateway Interface application. Every "
        "request you make is executed as a fresh process by "
        "<CODE>fcgiwrap</CODE>, which speaks FastCGI to the world's smallest "
        "static webserver. No threads. No frameworks. Just "
        "<CODE>read(2)</CODE>, <CODE>write(2)</CODE> and "
        "<CODE>environ[]</CODE>.</P>\n"
        "<TABLE BORDER=1 CELLPADDING=8 CELLSPACING=0 BORDERCOLOR=\"#00ff00\" WIDTH=\"100%%\"><TR>"
        "<TD WIDTH=\"50%%\"><B><A HREF=\"/board\">&#9997; Sign the guestbook</A></B><BR>"
        "Leave a message for other visitors. Stored in a plain text file, "
        "read back newest-first.<BR><BR>"
        "<B><A HREF=\"/counter\">&#128190; Hit counter</A></B><BR>"
        "How many times has this binary been exec'd?</TD>"
        "<TD WIDTH=\"50%%\"><B><A HREF=\"/env\">&#128269; Inspect the CGI environment</A></B><BR>"
        "See exactly which variables the webserver hands to CGI.<BR><BR>"
        "<B><A HREF=\"/time\">&#128336; Server clock</A></B><BR>"
        "What time is it on the machine hosting this page?</TD></TR></TABLE><BR>\n"
        "<CENTER><TABLE BORDER=1 CELLPADDING=4 BORDERCOLOR=\"#00ff00\"><CAPTION>"
        "<B>TOTAL HITS</B></CAPTION><TR><TD>");
    counter_digits(b, hits);
    buf_str(b, "</TD></TR></TABLE></CENTER><BR>\n");
    page_foot(b);
}

static void render_env(Buf *b) {
    page_head(b, "ENV");
    buf_str(b, "<P>Environment variables visible to the CGI process "
               "(filtered to the interesting ones):</P><PRE>\n");
    static const char *want[] = {
        "REQUEST_METHOD", "REQUEST_URI", "SCRIPT_NAME", "SCRIPT_FILENAME",
        "PATH_INFO", "PATH_TRANSLATED", "QUERY_STRING", "CONTENT_TYPE",
        "CONTENT_LENGTH", "REMOTE_ADDR", "REMOTE_HOST", "SERVER_NAME",
        "SERVER_PORT", "SERVER_PROTOCOL", "SERVER_SOFTWARE", "GATEWAY_INTERFACE",
        "HTTP_HOST", "HTTP_USER_AGENT", "HTTP_COOKIE", "HTTP_ACCEPT",
        "HTTP_CONNECTION", "DOCUMENT_ROOT", NULL
    };
    for (int i = 0; want[i]; i++) {
        const char *v = getenv(want[i]);
        if (!v) continue;
        char *esc = escape(v);
        buf_fmt(b, "%-18s = %s\n", want[i], esc ? esc : "");
        free(esc);
    }
    buf_str(b, "</PRE>\n");
    page_foot(b);
}

static void render_time(Buf *b) {
    char ts[32];
    time_t now = time(NULL);
    timestamp(ts);
    page_head(b, "CLOCK");
    buf_str(b, "<CENTER><H2>");
    counter_digits(b, (long)now);
    buf_str(b, "</H2><P>Epoch seconds above; local time: <B>");
    buf_fmt(b, "%s</B></P></CENTER>\n", ts);
    page_foot(b);
}

/* --------------------------------------------------------------- guestbook */
static size_t content_length_global; /* set by main() from CONTENT_LENGTH */

/* Sanitize a stored field: strip control characters, collapse whitespace. */
static void sanitize(char *s, size_t cap) {
    size_t n = strlen(s);
    if (n >= cap) n = cap - 1;
    size_t w = 0;
    int last_space = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
        if (c < 32 && c != 0) c = '?';
        if (c == ' ') { if (last_space) continue; last_space = 1; }
        else last_space = 0;
        s[w++] = (char)c;
    }
    s[w] = 0;
    /* trim trailing spaces */
    while (w && s[w - 1] == ' ') s[--w] = 0;
}

static void render_board(Buf *b) {
    page_head(b, "GUESTBOOK");
    buf_str(b,
        "<CENTER><H2><U>SIGN THE GUESTBOOK</U></H2></CENTER>\n"
        "<TABLE BORDER=1 CELLPADDING=8 BORDERCOLOR=\"#00ff00\" WIDTH=\"100%%\">"
        "<FORM METHOD=POST ACTION=\"/post\"><TR><TD>\n"
        "<TABLE BORDER=0 CELLPADDING=4><TR><TD NOWRAP><B>Name:</B></TD>"
        "<TD><INPUT TYPE=\"text\" NAME=\"name\" SIZE=40 MAXLENGTH=60></TD></TR>"
        "<TR><TD NOWRAP><B>Message:</B></TD>"
        "<TD><INPUT TYPE=\"text\" NAME=\"message\" SIZE=60 MAXLENGTH=200></TD></TR>"
        "<TR><TD></TD><TD><INPUT TYPE=\"submit\" VALUE=\"  Sign!  \"></TD></TR>"
        "</TABLE>\n"
        "</TD></TR></FORM></TABLE><BR>\n");

    /* Existing messages, newest first. */
    const char *log = data_dir_file("board.log");
    int fd = open(log, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        buf_str(b, "<CENTER><I>No messages yet. Be the first!</I></CENTER>\n");
    } else {
        static char all[256 * 1024];
        ssize_t got = 0, n;
        while (got < (ssize_t)sizeof(all) - 1 &&
               (n = read(fd, all + got, sizeof(all) - 1 - (size_t)got)) > 0)
            got += n;
        close(fd);
        all[got] = 0;
        /* collect lines into an index array, then emit in reverse */
#define MAXLINES 512
        static char *lines[MAXLINES];
        int count = 0;
        for (char *p = all; *p && count < MAXLINES;) {
            char *nl = strchr(p, '\n');
            if (nl) *nl = 0; /* terminate each line in place */
            lines[count] = p;
            count++;
            if (!nl) break;
            p = nl + 1;
            while (*p == '\n') p++; /* skip blank lines */
        }
        buf_fmt(b, "<CENTER><H3>%d message%s on record</H3></CENTER>\n"
                   "<TABLE BORDER=1 CELLPADDING=6 CELLSPACING=0 "
                   "BORDERCOLOR=\"#00ff00\" WIDTH=\"100%%\">\n",
                count, count == 1 ? "" : "s");
        for (int i = count - 1; i >= 0; i--) {
            char *line = lines[i];
            char *tab1 = strchr(line, '\t');
            char *tab2 = tab1 ? strchr(tab1 + 1, '\t') : NULL;
            char tsbuf[32], namebuf[64], msgbuf[256];
            if (tab1 && tab2) {
                size_t tlen = (size_t)(tab1 - line);
                size_t nlen = (size_t)(tab2 - tab1 - 1);
                if (tlen >= sizeof(tsbuf)) tlen = sizeof(tsbuf) - 1;
                if (nlen >= sizeof(namebuf)) nlen = sizeof(namebuf) - 1;
                memcpy(tsbuf, line, tlen); tsbuf[tlen] = 0;
                memcpy(namebuf, tab1 + 1, nlen); namebuf[nlen] = 0;
                snprintf(msgbuf, sizeof(msgbuf), "%s", tab2 + 1);
            } else {
                snprintf(namebuf, sizeof(namebuf), "anonymous");
                snprintf(msgbuf, sizeof(msgbuf), "%s", line);
                tsbuf[0] = 0;
            }
            char *en = escape(namebuf);
            char *em = escape(msgbuf);
            buf_fmt(b,
                "<TR><TD NOWRAP WIDTH=\"160\"><FONT SIZE=\"1\"><B>%s</B></FONT></TD>"
                "<TD><B>%s</B> wrote:<BR>%s</TD></TR>\n",
                tsbuf[0] ? tsbuf : "&mdash;", en ? en : "?", em ? em : "?");
            free(en); free(em);
        }
        buf_str(b, "</TABLE>\n");
    }
    page_foot(b);
}

static void handle_post(Buf *b) {
    /* Body arrives on fd 0 per CONTENT_LENGTH. */
    size_t blen = 0;
    char *body = read_body(content_length_global, &blen);
    Field fields[8];
    int count = parse_form(body ? body : "", blen, fields, 8);
    free(body);

    char name[512], message[512]; /* match Field.value capacity; sanitize clamps */
    snprintf(name, sizeof(name), "%s", form_value(fields, count, "name"));
    snprintf(message, sizeof(message), "%s", form_value(fields, count, "message"));
    sanitize(name, sizeof(name));
    sanitize(message, sizeof(message));
    if (!name[0]) snprintf(name, sizeof(name), "anonymous");
    if (!message[0]) snprintf(message, sizeof(message), "(silent treatment)");

    char ts[32];
    timestamp(ts);
    char line[1100]; /* ts + name + message, all clamped by sanitize() */
    int n = snprintf(line, sizeof(line), "%s\t%s\t%s\n", ts, name, message);
    if (n > 0) append_line(data_dir_file("board.log"), line, (size_t)n);

    page_head(b, "GUESTBOOK");
    buf_str(b,
        "<CENTER><H2>&#10004; MESSAGE RECEIVED</H2></CENTER>\n"
        "<CENTER><P>Thank you, <B>");
    { char *e = escape(name); buf_str(b, e ? e : "?"); free(e); }
    buf_str(b,
        "</B>! Your message has been appended to board.log with a single "
        "O_APPEND write(2).</P>"
        "<P><A HREF=\"/board\">&#8592; Back to the guestbook</A></P></CENTER>\n");
    page_foot(b);
}

static void render_404(Buf *b) {
    buf_fmt(b,
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
        "<HTML><HEAD><TITLE>404 Not Found :: cgi-retro</TITLE></HEAD>\n"
        "<BODY BGCOLOR=\"#000000\" TEXT=\"#00ff00\" LINK=\"#00ffff\" "
        "STYLE=\"font-family:'Courier New',monospace;\">\n"
        "<CENTER><H1><BLINK>404</BLINK></H1>"
        "<H2>THE REQUESTED DOCUMENT COULD NOT BE FOUND</H2>"
        "<P>This error is period-accurate.</P>"
        "<P><A HREF=\"/\">&#8592; Return to the home page</A></P></CENTER>\n"
        "</BODY></HTML>\n");
}

/* ------------------------------------------------------------------- main */
int main(void) {
    Request r;
    Buf page = {NULL, 0, 0};
    int status = 200;
    const char *ctype = "text/html; charset=utf-8";

    r.method = getenv_or("REQUEST_METHOD", "GET");
    r.uri = getenv_or("REQUEST_URI", "/");
    r.query = getenv_or("QUERY_STRING", "");
    {
        const char *cl = getenv("CONTENT_LENGTH");
        char *end;
        unsigned long v = cl ? strtoul(cl, &end, 10) : 0;
        if (cl && (!end || *end)) v = 0;
        if (v > 65536) v = 65536; /* safety cap */
        content_length_global = v;
    }
    r.content_type = getenv_or("CONTENT_TYPE", "");
    parse_path(&r);

    ensure_data_dir();
    /* Count every dispatch as a hit (the classic Web 1.0 ritual). */
    append_line(data_dir_file("hits.log"), "hit\n", 4);

    if (!strcmp(r.path, "/") || !strcmp(r.path, "")) {
        render_home(&page);
    } else if (!strcmp(r.path, "/board")) {
        if (!strcmp(r.method, "POST")) handle_post(&page);
        else render_board(&page);
    } else if (!strcmp(r.path, "/post")) {
        if (!strcmp(r.method, "POST")) handle_post(&page);
        else { render_404(&page); status = 404; }
    } else if (!strcmp(r.path, "/env")) {
        render_env(&page);
    } else if (!strcmp(r.path, "/time")) {
        render_time(&page);
    } else if (!strcmp(r.path, "/counter")) {
        /* Counter page: standalone odometer. */
        page_head(&page, "HIT COUNTER");
        buf_str(&page, "<CENTER><H2>PAGE VIEWS (this binary's exec count)</H2>");
        counter_digits(&page, count_lines(data_dir_file("hits.log")));
        buf_str(&page, "</CENTER><BR>\n");
        page_foot(&page);
    } else {
        render_404(&page);
        status = 404;
    }

    respond(status == 200 ? "200 OK" : "404 Not Found", ctype,
            page.p ? page.p : "", page.len);
    free(page.p);
    return 0;
}
