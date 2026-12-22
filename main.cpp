// main.cpp - qFXP: dual-pane FTP / FTPS / FXP client (Qt 5.12+ or Qt 6, single file)
//
//   - each pane shows your computer or a server; the arrow buttons copy the selection to the other pane:
//       local -> server = upload, server -> local = download, server -> server = FXP (server to server,
//       the data never passes through this computer), local -> local = plain copy
//   - one command queue per connection with proper reply handling (multi-line replies, 1xx then 2xx),
//     passive mode (PASV, EPSV fallback), binary transfers, transfer queue with progress
//   - FTPS: explicit TLS (AUTH TLS) for the control connection and the data connections (PROT P);
//     self-signed certificates only when the site says so
//   - site manager (SQLite in the app data folder), last connection remembered, splash screen (logo.png)

#include <QtWidgets>
#include <QtNetwork>
#include <QtSql>
#include <functional>

#if QT_VERSION >= QT_VERSION_CHECK(5, 15, 0)
#define SOCKET_ERROR_SIGNAL &QAbstractSocket::errorOccurred
#else
#define SOCKET_ERROR_SIGNAL static_cast<void (QAbstractSocket::*)(QAbstractSocket::SocketError)>(&QAbstractSocket::error)
#endif

static QString humanSize(qint64 n) {
    if (n < 0) return QString();
    if (n < 1024) return QString::number(n) + " B";
    const char *u[] = {"KB", "MB", "GB", "TB"}; double v = n; int i = -1;
    do { v /= 1024; i++; } while (v >= 1024 && i < 3);
    return QString::number(v, 'f', v < 10 ? 1 : 0) + " " + u[i];
}

// -----------------------------
// Site record
struct Site {
    int id = -1;
    QString name, host, user, pass, initialDir;
    quint16 port = 21;
    bool tls = false;           // explicit FTPS (AUTH TLS)
    bool acceptSelfSigned = false;
};

// -----------------------------
// Site Manager using SQLite (in the app data folder, not wherever the program was started from)
class SiteManager : public QObject {
    Q_OBJECT
public:
    explicit SiteManager(QObject *parent = nullptr) : QObject(parent) {
        const QString dir = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        QDir().mkpath(dir);
        db = QSqlDatabase::addDatabase("QSQLITE", "qfxp-sites-" + QUuid::createUuid().toString());
        db.setDatabaseName(dir + "/sites.db");
        if (!db.open()) { qWarning() << "Failed to open sqlite db:" << db.lastError().text(); return; }
        QSqlQuery q(db);
        q.exec("CREATE TABLE IF NOT EXISTS sites (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, host TEXT, port INTEGER, user TEXT, pass TEXT, initialDir TEXT)");
        QStringList cols; q.exec("PRAGMA table_info(sites)"); while (q.next()) cols << q.value(1).toString();
        if (!cols.contains("initialDir")) q.exec("ALTER TABLE sites ADD COLUMN initialDir TEXT");
        if (!cols.contains("tls")) q.exec("ALTER TABLE sites ADD COLUMN tls INTEGER NOT NULL DEFAULT 0");
        if (!cols.contains("selfSigned")) q.exec("ALTER TABLE sites ADD COLUMN selfSigned INTEGER NOT NULL DEFAULT 0");
        q.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_sites_name ON sites(name)");
    }
    QString path() const { return db.databaseName(); }
    QList<Site> allSites() const {
        QList<Site> out; QSqlQuery q(db);
        q.exec("SELECT id, name, host, port, user, pass, COALESCE(initialDir,''), tls, selfSigned FROM sites ORDER BY name COLLATE NOCASE");
        while (q.next()) {
            Site s; s.id = q.value(0).toInt(); s.name = q.value(1).toString(); s.host = q.value(2).toString(); s.port = quint16(q.value(3).toInt());
            s.user = q.value(4).toString(); s.pass = q.value(5).toString(); s.initialDir = q.value(6).toString();
            s.tls = q.value(7).toInt(); s.acceptSelfSigned = q.value(8).toInt(); out << s;
        }
        return out;
    }
    Site site(const QString &name) const { for (const Site &s : allSites()) if (s.name == name) return s; return Site(); }
    // saves a new site or updates the one with the same name (the old version added a duplicate every time)
    bool saveSite(const Site &s) {
        QSqlQuery q(db);
        q.prepare("INSERT INTO sites(name,host,port,user,pass,initialDir,tls,selfSigned) VALUES(?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(name) DO UPDATE SET host=excluded.host, port=excluded.port, user=excluded.user, pass=excluded.pass, "
                  "initialDir=excluded.initialDir, tls=excluded.tls, selfSigned=excluded.selfSigned");
        for (const QVariant &v : {QVariant(s.name), QVariant(s.host), QVariant(s.port), QVariant(s.user), QVariant(s.pass), QVariant(s.initialDir), QVariant(int(s.tls)), QVariant(int(s.acceptSelfSigned))})
            q.addBindValue(v);
        if (q.exec()) return true;
        // SQLite older than 3.24 (no upsert): update, else insert
        QSqlQuery u(db); u.prepare("UPDATE sites SET host=?, port=?, user=?, pass=?, initialDir=?, tls=?, selfSigned=? WHERE name=?");
        for (const QVariant &v : {QVariant(s.host), QVariant(s.port), QVariant(s.user), QVariant(s.pass), QVariant(s.initialDir), QVariant(int(s.tls)), QVariant(int(s.acceptSelfSigned)), QVariant(s.name)})
            u.addBindValue(v);
        if (u.exec() && u.numRowsAffected() > 0) return true;
        QSqlQuery i(db); i.prepare("INSERT INTO sites(name,host,port,user,pass,initialDir,tls,selfSigned) VALUES(?,?,?,?,?,?,?,?)");
        for (const QVariant &v : {QVariant(s.name), QVariant(s.host), QVariant(s.port), QVariant(s.user), QVariant(s.pass), QVariant(s.initialDir), QVariant(int(s.tls)), QVariant(int(s.acceptSelfSigned))})
            i.addBindValue(v);
        return i.exec();
    }
    bool deleteSite(const QString &name) { QSqlQuery q(db); q.prepare("DELETE FROM sites WHERE name=?"); q.addBindValue(name); return q.exec(); }
private:
    QSqlDatabase db;
};

// -----------------------------
// FTP replies and directory entries
struct FtpReply {
    int code = 0;
    QString text;              // every line of the reply
    bool ok() const { return code >= 200 && code < 400; }
};
struct RemoteEntry { QString name, target; qint64 size = -1; bool isDir = false, isLink = false; QString modified; int mode = -1; };   // mode: permission bits, -1 = unknown
// "rwxr-xr--" (+ s/S/t/T) -> octal permission bits
static int modeFromRwx(const QString &p) {
    if (p.size() != 9) return -1;
    int m = 0;
    for (int i = 0; i < 9; i++) { const QChar c = p[i]; const int bit = 1 << (8 - i);
        if (c == 'r' || c == 'w' || c == 'x' || c == 's' || c == 't') m |= bit; }
    if (p[2] == 's' || p[2] == 'S') m |= 04000;
    if (p[5] == 's' || p[5] == 'S') m |= 02000;
    if (p[8] == 't' || p[8] == 'T') m |= 01000;
    return m;
}

// Parses one LIST line (Unix "ls -l" style or Windows/IIS style). Returns false for totals / junk.
static bool parseListLine(const QString &l, RemoteEntry &e) {
    static const QRegularExpression win("^(\\d{2}-\\d{2}-\\d{2,4})\\s+(\\d{1,2}:\\d{2}(?:[AP]M)?)\\s+(<DIR>|\\d+)\\s+(.+)$", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression unix_("^([dlcbps-])([rwxsStT-]{9})\\S*\\s+\\d+\\s+\\S+\\s+(?:\\S+\\s+)?(\\d+)\\s+(\\w{3}\\s+\\d{1,2}\\s+(?:\\d{1,2}:\\d{2}|\\d{4}))\\s+(.+)$");
    QRegularExpressionMatch m = win.match(l);
    if (m.hasMatch()) { e.isDir = m.captured(3).toUpper() == "<DIR>"; e.size = e.isDir ? -1 : m.captured(3).toLongLong(); e.name = m.captured(4).trimmed(); e.modified = m.captured(1) + " " + m.captured(2); return true; }
    m = unix_.match(l);
    if (m.hasMatch()) {
        e.isDir = m.captured(1) == "d"; e.isLink = m.captured(1) == "l"; e.mode = modeFromRwx(m.captured(2)); e.size = e.isDir ? -1 : m.captured(3).toLongLong();
        e.modified = m.captured(4); e.name = m.captured(5);
        if (e.isLink) { const int a = e.name.indexOf(" -> "); if (a > 0) { e.target = e.name.mid(a + 4); e.name = e.name.left(a); } }
        return true;
    }
    return false;
}
// MLSD line: "type=dir;size=0;modify=20260101120000; name"
static bool parseMlsdLine(const QString &l, RemoteEntry &e) {
    const int sp = l.indexOf(' '); if (sp < 0) return false;
    e.name = l.mid(sp + 1);
    for (const QString &f : l.left(sp).split(';')) {
        const int eq = f.indexOf('='); if (eq < 0) continue;
        const QString k = f.left(eq).toLower(), v = f.mid(eq + 1);
        if (k == "type") { const QString t = v.toLower(); if (t == "cdir" || t == "pdir") return false; e.isDir = t == "dir" || t.startsWith("os.unix=slink"); e.isLink = t.startsWith("os.unix=slink"); }
        else if (k == "size" || k == "sizd") e.size = v.toLongLong();
        else if (k == "unix.mode") { QString o = v; if (o.startsWith("0o", Qt::CaseInsensitive)) o = o.mid(2);   // "0644", some servers "0o644"
                                     bool ok = false; const int md = o.toInt(&ok, 8); if (ok) e.mode = md; }
        else if (k == "modify" && v.size() >= 12) e.modified = v.left(4) + "-" + v.mid(4, 2) + "-" + v.mid(6, 2) + " " + v.mid(8, 2) + ":" + v.mid(10, 2);
    }
    if (e.isDir) e.size = -1;
    return !e.name.isEmpty();
}

// -----------------------------
// FTP / FTPS client: one control connection, a job queue (one command or data transfer at a time)
class FtpClient : public QObject {
    Q_OBJECT
public:
    explicit FtpClient(QObject *parent = nullptr) : QObject(parent) {
        ctrl = new QSslSocket(this);
        connect(ctrl, &QSslSocket::readyRead, this, &FtpClient::onControlReady);
        connect(ctrl, &QSslSocket::connected, this, [this] { emit log("Connected, waiting for the server greeting..."); });
        connect(ctrl, &QSslSocket::disconnected, this, [this] { onDisconnected(); });
        connect(ctrl, SOCKET_ERROR_SIGNAL, this, [this](QAbstractSocket::SocketError) {
            emit log("Connection error: " + ctrl->errorString());
            if (ctrl->state() != QAbstractSocket::ConnectedState) onDisconnected();
        });
        connect(ctrl, QOverload<const QList<QSslError> &>::of(&QSslSocket::sslErrors), this, [this](const QList<QSslError> &errs) { onSslErrors(ctrl, errs); });
        connect(ctrl, &QSslSocket::encrypted, this, [this] { emit log("TLS on: " + ctrl->sessionCipher().name() + " (" + ctrl->sessionCipher().protocolString() + ")"); afterTls(); });
        timeout = new QTimer(this); timeout->setSingleShot(true);
        connect(timeout, &QTimer::timeout, this, [this] { emit log("No answer from the server for 30 s - giving up on the current step."); failCurrent(421, "timeout"); });
    }

    // ---- connection
    void connectToHost(const Site &s) {
        site = s; ready = false; mlsd = false; buf.clear(); jobs.clear(); cur.reset(); pwd = "/";
        emit log(QString("Connecting to %1:%2%3...").arg(s.host).arg(s.port).arg(s.tls ? " (FTPS, explicit TLS)" : ""));
        QSslConfiguration cfg = ctrl->sslConfiguration();
        cfg.setSslOption(QSsl::SslOptionDisableSessionPersistence, false);     // data channels may need to resume this TLS session
        cfg.setPeerVerifyMode(QSslSocket::VerifyPeer);
        ctrl->setSslConfiguration(cfg);
        ctrl->setPeerVerifyName(s.host);
        ctrl->connectToHost(s.host, s.port);
        stage = Stage::Greeting; armTimeout();
    }
    void disconnectFromHost() {
        if (ctrl->state() == QAbstractSocket::UnconnectedState) return;
        jobs.clear();
        if (ready) { ready = false; rawSend("QUIT"); QTimer::singleShot(1500, this, [this] { ctrl->abort(); }); }
        else ctrl->abort();
    }
    bool isReady() const { return ready; }
    QString path() const { return pwd; }
    QString hostLabel() const { return site.user + "@" + site.host; }
    QHostAddress peer() const { return ctrl->peerAddress(); }
    const Site &siteInfo() const { return site; }

    // ---- directory operations (each refreshes the listing when done)
    void changeDir(const QString &dir) {
        enqueueCmd("CWD " + dir, [this, dir](const FtpReply &r) {
            if (!r.ok()) emit log("Can't open " + dir + ": " + r.text.trimmed());
            updatePwd(); list();
        });
    }
    void cdUp() { enqueueCmd("CDUP", [this](const FtpReply &) { updatePwd(); list(); }); }
    void makeDir(const QString &name) { enqueueCmd("MKD " + name, [this](const FtpReply &r) { report("Create folder", r); list(); }); }
    void removeEntry(const RemoteEntry &e) {
        enqueueCmd((e.isDir ? "RMD " : "DELE ") + e.name, [this, e](const FtpReply &r) { report((e.isDir ? "Remove folder " : "Delete ") + e.name, r); list(); });
    }
    void chmodEntry(const QString &name, int mode) {     // SITE CHMOD: most Unix FTP servers support it (Windows/IIS usually don't)
        const QString oct = QString::number(mode & 07777, 8).rightJustified(3, '0');
        enqueueCmd("SITE CHMOD " + oct + " " + name, [this, name, oct](const FtpReply &r) { report("Permissions " + oct + " on " + name, r); list(); });
    }
    // A command typed by the user. Commands that open a data connection would leave the queue waiting for
    // data that never comes, so those are refused here - the panes do listings and transfers.
    bool rawCommand(const QString &cmd, QString *why = nullptr) {
        const QString c = cmd.trimmed(), verb = c.section(' ', 0, 0).toUpper();
        static const QStringList data{"LIST", "NLST", "MLSD", "RETR", "STOR", "STOU", "APPE", "PASV", "EPSV", "PORT", "EPRT", "REST", "ABOR"};
        static const QStringList session{"USER", "PASS", "AUTH", "PBSZ", "PROT", "CCC", "REIN"};
        if (c.isEmpty()) { if (why) *why = "type a command"; return false; }
        if (c.contains('\r') || c.contains('\n')) { if (why) *why = "one command per line"; return false; }
        if (data.contains(verb)) { if (why) *why = verb + " needs a data connection - use the panes for listings and transfers"; return false; }
        if (session.contains(verb)) { if (why) *why = verb + " would change the login/encryption - use Connect / the TLS box instead"; return false; }
        if (!isReady()) { if (why) *why = "not connected"; return false; }
        enqueueCmd(c, [this, verb](const FtpReply &r) {         // the reply lines themselves are already in the log (<-)
            emit log(QString("Command %1 finished: %2").arg(verb).arg(r.ok() ? "ok (" + QString::number(r.code) + ")" : "refused (" + QString::number(r.code) + ")"));
            updatePwd(); list();                              // the command may have changed the folder or the files
        });
        return true;
    }
    void renameEntry(const QString &from, const QString &to) {
        enqueueCmd("RNFR " + from, [this, to](const FtpReply &r) {
            if (r.code != 350) { report("Rename", r); return; }
            enqueueCmd("RNTO " + to, [this](const FtpReply &r2) { report("Rename", r2); list(); }, true);
        });
    }
    void list() {
        Job j; j.kind = mlsd ? Job::Mlsd : Job::List; j.buffer = std::make_shared<QByteArray>();
        j.done = [this, j](const FtpReply &r) {
            if (!r.ok()) { emit log("Listing failed: " + r.text.trimmed()); return; }
            QVector<RemoteEntry> out;
            for (const QString &line : QString::fromUtf8(*j.buffer).split(QRegularExpression("\\r?\\n"))) {
                if (line.trimmed().isEmpty()) continue;
                RemoteEntry e; if (!(j.kind == Job::Mlsd ? parseMlsdLine(line, e) : parseListLine(line, e))) continue;
                if (e.name == "." || e.name == "..") continue;
                out << e;
            }
            std::sort(out.begin(), out.end(), [](const RemoteEntry &a, const RemoteEntry &b) { return a.isDir != b.isDir ? a.isDir : a.name.compare(b.name, Qt::CaseInsensitive) < 0; });
            emit listed(out);
        };
        enqueue(j);
    }
    // ---- transfers (queued behind whatever is running on this connection)
    void download(const QString &remote, const QString &localPath, qint64 size, const QString &tag) {
        Job j; j.kind = Job::Retr; j.arg = remote; j.local = localPath; j.size = size; j.tag = tag;
        j.done = [this, tag, localPath](const FtpReply &r) { if (!r.ok()) QFile::remove(localPath + ".part"); emit transferFinished(tag, r.ok(), r.ok() ? "done" : r.text.trimmed()); };
        enqueue(j);
    }
    void upload(const QString &localPath, const QString &remote, const QString &tag) {
        Job j; j.kind = Job::Stor; j.arg = remote; j.local = localPath; j.size = QFileInfo(localPath).size(); j.tag = tag;
        j.done = [this, tag](const FtpReply &r) { emit transferFinished(tag, r.ok(), r.ok() ? "done" : r.text.trimmed()); if (r.ok()) list(); };
        enqueue(j);
    }
    // Stops the transfer running on this connection right away (ABOR is sent ahead of the queue).
    // Used by FXP when the other server failed, so this side doesn't wait for data that never comes.
    void abortCurrent() {
        if (!cur || cur->job.kind != Job::Cmd) return;
        cur->aborting = true; rawSend("ABOR");
    }
    // ---- raw command (used by FXP): final reply to `done`, an optional callback on the 1xx reply
    void enqueueCmd(const QString &cmd, std::function<void(const FtpReply &)> done, bool front = false, std::function<void(const FtpReply &)> prelim = {}) {
        Job j; j.kind = Job::Cmd; j.arg = cmd; j.done = done; j.prelim = prelim;
        if (front) { jobs.prepend(j); if (!cur) next(); } else enqueue(j);
    }

signals:
    void log(const QString &msg);
    void loggedIn();
    void disconnected();
    void listed(const QVector<RemoteEntry> &entries);
    void pathChanged(const QString &path);
    void progress(const QString &tag, qint64 done, qint64 total);
    void transferFinished(const QString &tag, bool ok, const QString &msg);

private:
    enum class Stage { Off, Greeting, AuthTls, Tls, User, Pass, Setup, Ready };
    struct Job {
        enum Kind { Cmd, List, Mlsd, Retr, Stor } kind = Cmd;
        QString arg, local, tag; qint64 size = -1;
        std::function<void(const FtpReply &)> done, prelim;
        std::shared_ptr<QByteArray> buffer;
    };
    struct Running {                      // the job in progress
        Job job; bool sentData = false, finalSeen = false, dataClosed = false, failed = false;
        FtpReply final; QSslSocket *data = nullptr; QFile *file = nullptr; qint64 moved = 0; bool storDone = false, aborting = false, go = false;   // go: the server said 1xx to STOR - only then may data flow
    };
    QSslSocket *ctrl; QTimer *timeout;
    Site site; Stage stage = Stage::Off; bool ready = false, mlsd = false, protP = false;
    QByteArray buf; QStringList replyLines; QString replyCode;
    QList<Job> jobs; std::unique_ptr<Running> cur; QString pwd = "/";
    std::function<void(const FtpReply &)> setupCb;      // login sequence step waiting for a reply
    int swallow = 0;                                     // replies still owed to an ABOR (not meant for the next command)

    void armTimeout() { timeout->start(30000); }
    void report(const QString &what, const FtpReply &r) { emit log(QString("%1: %2").arg(what, r.ok() ? "ok" : "refused - " + r.text.trimmed())); }
    void rawSend(const QString &cmd) {
        emit log("-> " + (cmd.startsWith("PASS ") ? QString("PASS ********") : cmd));
        ctrl->write((cmd + "\r\n").toUtf8()); armTimeout();
    }
    void enqueue(const Job &j) { jobs << j; if (ready && !cur) next(); }
    void next() {
        if (!ready || cur || jobs.isEmpty()) return;
        cur.reset(new Running); cur->job = jobs.takeFirst();
        if (cur->job.kind == Job::Cmd) { rawSend(cur->job.arg); return; }
        startPassive(false);
    }
    void finish(const FtpReply &r) {
        timeout->stop();
        std::unique_ptr<Running> done = std::move(cur);
        // an aborted transfer: the server answers "426 aborted" and then "226/225 ABOR ok" - the second
        // reply must not be taken as the answer to the next command, so wait a moment and swallow it
        const bool aborted = done->aborting && r.code >= 400;
        if (aborted) swallow = 1;
        if (done->data) { done->data->disconnect(this); done->data->abort(); done->data->deleteLater(); }
        if (done->file) {
            done->file->close();
            if (done->job.kind == Job::Retr) {
                if (r.ok()) { QFile::remove(done->job.local); done->file->rename(done->job.local); }
            }
            delete done->file;
        }
        if (done->job.done) done->job.done(r);
        QTimer::singleShot(aborted ? 400 : 0, this, [this] { swallow = 0; next(); });
    }
    void failCurrent(int code, const QString &why) {
        if (!cur) { if (stage != Stage::Ready && stage != Stage::Off) { emit log("Login did not complete: " + why); ctrl->abort(); } return; }
        FtpReply r; r.code = code; r.text = why; finish(r);
    }
    // ---- passive data connection: PASV (EPSV if PASV is refused), then the data command
    void startPassive(bool epsv) {
        rawSend(epsv ? "EPSV" : "PASV");
        cur->job.prelim = nullptr;
        setupCb = [this, epsv](const FtpReply &r) {
            if (!cur) return;
            QString host; quint16 port = 0;
            if (!epsv && r.code == 227) {
                QRegularExpressionMatch m = QRegularExpression("(\\d+),(\\d+),(\\d+),(\\d+),(\\d+),(\\d+)").match(r.text);
                if (m.hasMatch()) {
                    host = QString("%1.%2.%3.%4").arg(m.captured(1), m.captured(2), m.captured(3), m.captured(4));
                    port = quint16(m.captured(5).toInt() * 256 + m.captured(6).toInt());
                    // a server behind NAT often announces its private address: use the address we reached it at
                    const QHostAddress a(host);
                    if (a.isNull() || a.isLoopback() != ctrl->peerAddress().isLoopback() || host == "0.0.0.0" || isPrivate(a) != isPrivate(ctrl->peerAddress()))
                        host = ctrl->peerAddress().toString();
                }
            } else if (epsv && r.code == 229) {
                QRegularExpressionMatch m = QRegularExpression("\\(\\|\\|\\|(\\d+)\\|\\)").match(r.text);
                if (m.hasMatch()) { host = ctrl->peerAddress().toString(); port = quint16(m.captured(1).toInt()); }
            }
            if (port == 0) {
                if (!epsv) { emit log("PASV refused, trying EPSV..."); startPassive(true); return; }
                failCurrent(r.code ? r.code : 425, "the server did not open a passive data port: " + r.text.trimmed()); return;
            }
            openData(host, port);
        };
    }
    static bool isPrivate(const QHostAddress &a) {
        return a.isInSubnet(QHostAddress("10.0.0.0"), 8) || a.isInSubnet(QHostAddress("172.16.0.0"), 12) || a.isInSubnet(QHostAddress("192.168.0.0"), 16);
    }
    void openData(const QString &host, quint16 port) {
        QSslSocket *d = new QSslSocket(this); cur->data = d;
        if (protP) {
            QSslConfiguration cfg = ctrl->sslConfiguration();                // same session -> TLS session resumption
            d->setSslConfiguration(cfg); d->setPeerVerifyName(site.host);
            connect(d, QOverload<const QList<QSslError> &>::of(&QSslSocket::sslErrors), this, [this, d](const QList<QSslError> &e) { onSslErrors(d, e); });
        }
        connect(d, &QSslSocket::readyRead, this, [this, d] { onDataReady(d); });
        connect(d, &QSslSocket::disconnected, this, [this, d] { if (cur && cur->data == d) {
            if (cur->job.kind == Job::Stor && !cur->storDone) emit log(QString("Upload: the data connection closed after %1 bytes, before the whole file was sent").arg(cur->moved));
            onDataReady(d); cur->dataClosed = true; maybeDone(); } });
        connect(d, &QSslSocket::bytesWritten, this, [this, d](qint64) { if (cur && cur->data == d) pumpUpload(); });
        connect(d, &QSslSocket::encryptedBytesWritten, this, [this, d](qint64) { if (cur && cur->data == d) pumpUpload(); });
        connect(d, SOCKET_ERROR_SIGNAL, this, [this, d](QAbstractSocket::SocketError e) {
            if (!cur || cur->data != d) return;
            if (e == QAbstractSocket::RemoteHostClosedError) return;          // normal end of a transfer
            emit log("Data connection: " + d->errorString());
            if (!cur->sentData) failCurrent(425, "can't open the data connection: " + d->errorString());
        });
        auto sendDataCmd = [this, d] {
            if (!cur || cur->data != d || cur->sentData) return;
            cur->sentData = true;
            const Job &j = cur->job;
            if (j.kind == Job::Retr) {
                cur->file = new QFile(j.local + ".part");
                if (!cur->file->open(QIODevice::WriteOnly)) { failCurrent(553, "can't write " + j.local); return; }
            }
            if (j.kind == Job::Stor) {
                cur->file = new QFile(j.local);
                if (!cur->file->open(QIODevice::ReadOnly)) { failCurrent(550, "can't read " + j.local); return; }
            }
            rawSend(j.kind == Job::List ? QString("LIST") : j.kind == Job::Mlsd ? QString("MLSD") : (j.kind == Job::Retr ? "RETR " : "STOR ") + j.arg);
        };
        if (protP) connect(d, &QSslSocket::encrypted, this, sendDataCmd);
        else connect(d, &QSslSocket::connected, this, sendDataCmd);
        if (protP) d->connectToHostEncrypted(host, port, site.host);
        else d->connectToHost(host, port);
        armTimeout();
    }
    void onDataReady(QSslSocket *d) {
        if (!cur || cur->data != d) return;
        const QByteArray chunk = d->readAll(); if (chunk.isEmpty()) return;
        armTimeout();
        if (cur->job.kind == Job::Retr && cur->file) { cur->file->write(chunk); cur->moved += chunk.size(); emit progress(cur->job.tag, cur->moved, cur->job.size); }
        else if (cur->job.buffer) cur->job.buffer->append(chunk);
    }
    void pumpUpload() {
        // Data may only be sent after the server's 1xx reply to STOR: some servers (e.g. pyftpdlib, often with TLS)
        // throw away whatever arrives on the data connection before the transfer has started -> a cut-off file.
        if (!cur || cur->job.kind != Job::Stor || !cur->file || !cur->data || cur->dataClosed || !cur->go) return;
        QSslSocket *d = cur->data;
        auto pending = [d] { return d->bytesToWrite() + d->encryptedBytesToWrite(); };
        if (cur->storDone) {
            // closing the data connection is what tells the server "end of file": only close once EVERY byte
            // (plain and TLS-encrypted buffers) has really gone out, or the upload arrives cut short
            if (pending() == 0 && d->state() == QAbstractSocket::ConnectedState) d->disconnectFromHost();
            return;
        }
        while (pending() < 256 * 1024) {
            const QByteArray chunk = cur->file->read(64 * 1024);
            if (chunk.isEmpty()) {
                cur->storDone = true;
                emit log(QString("Upload: all %1 of %2 bytes handed to the connection%3").arg(cur->moved).arg(cur->job.size).arg(cur->file->error() != QFileDevice::NoError ? " (read error: " + cur->file->errorString() + ")" : ""));
                if (pending() == 0) d->disconnectFromHost();
                return;
            }
            d->write(chunk); cur->moved += chunk.size(); emit progress(cur->job.tag, cur->moved, cur->job.size);
        }
        armTimeout();
    }
    void maybeDone() {
        if (!cur || !cur->finalSeen) return;
        const bool needsData = cur->job.kind != Job::Cmd && cur->final.ok();
        if (needsData && !cur->dataClosed) return;                         // 226 can arrive before the last data bytes
        finish(cur->final);
    }
    // ---- control replies
    void onControlReady() {
        buf.append(ctrl->readAll());
        int i;
        while ((i = buf.indexOf('\n')) >= 0) {
            QString line = QString::fromUtf8(buf.left(i)); buf.remove(0, i + 1);
            if (line.endsWith('\r')) line.chop(1);
            emit log("<- " + line);
            // multi-line replies: "123-first line" ... "123 last line"
            if (replyCode.isEmpty()) {
                if (line.size() < 3 || !line.left(3).toInt()) continue;
                if (line.size() > 3 && line[3] == '-') { replyCode = line.left(3); replyLines = QStringList{line}; continue; }
                FtpReply r; r.code = line.left(3).toInt(); r.text = line.mid(4); onReply(r);
            } else {
                replyLines << line;
                if (line.startsWith(replyCode + " ")) {
                    FtpReply r; r.code = replyCode.toInt(); r.text = replyLines.join('\n'); replyCode.clear(); replyLines.clear(); onReply(r);
                }
            }
        }
    }
    void onReply(const FtpReply &r) {
        timeout->stop();
        if (r.code == 421) { emit log("The server closed the session: " + r.text); ctrl->abort(); return; }
        if (stage != Stage::Ready) { loginStep(r); return; }
        if (setupCb) { auto cb = setupCb; setupCb = nullptr; cb(r); return; }       // PASV / EPSV answer
        if (!cur) { if (swallow > 0 && (r.code == 225 || r.code == 226)) swallow--; return; }   // ABOR's own answer, or unsolicited
        if (cur->aborting && (r.code == 225 || r.code == 226) && !cur->finalSeen) { FtpReply a; a.code = 426; a.text = "aborted"; cur->final = a; cur->finalSeen = true; cur->dataClosed = true; maybeDone(); return; }
        if (r.code < 200) { if (cur->job.prelim) cur->job.prelim(r); if (cur->job.kind == Job::Stor) { cur->go = true; pumpUpload(); } armTimeout(); return; }
        cur->final = r; cur->finalSeen = true;
        if (!r.ok() && cur->data) { cur->dataClosed = true; }
        maybeDone();
        if (cur && cur->job.kind != Job::Cmd) armTimeout();
    }
    // ---- login sequence
    void loginStep(const FtpReply &r) {
        switch (stage) {
        case Stage::Greeting:
            if (r.code != 220) { emit log("Unexpected greeting - closing."); ctrl->abort(); return; }
            if (site.tls) { stage = Stage::AuthTls; rawSend("AUTH TLS"); }
            else { stage = Stage::User; rawSend("USER " + (site.user.isEmpty() ? QString("anonymous") : site.user)); }
            return;
        case Stage::AuthTls:
            if (r.code != 234) { emit log("The server does not offer TLS (AUTH TLS refused) - not continuing without encryption."); ctrl->abort(); return; }
            stage = Stage::Tls; ctrl->startClientEncryption(); armTimeout(); return;
        case Stage::User:
            if (r.code == 230) { setup(); return; }
            if (r.code != 331) { emit log("Login refused: " + r.text); ctrl->abort(); return; }
            stage = Stage::Pass; rawSend("PASS " + site.pass); return;
        case Stage::Pass:
            if (r.code != 230 && r.code != 202) { emit log("Login refused: " + r.text); ctrl->abort(); return; }
            setup(); return;
        case Stage::Setup:
            if (setupCb) { auto cb = setupCb; setupCb = nullptr; cb(r); }
            return;
        default: return;
        }
    }
    void afterTls() { if (stage == Stage::Tls) { stage = Stage::User; rawSend("USER " + (site.user.isEmpty() ? QString("anonymous") : site.user)); } }
    void setup() {                       // after login: (PBSZ/PROT), binary mode, features, current folder
        stage = Stage::Setup;
        auto steps = std::make_shared<QStringList>();
        if (site.tls) *steps << "PBSZ 0" << "PROT P";
        *steps << "TYPE I" << "FEAT" << "PWD";
        auto run = std::make_shared<std::function<void()>>();
        *run = [this, steps, run] {
            if (steps->isEmpty()) {
                stage = Stage::Ready; ready = true; emit log("Logged in to " + site.host + ".");
                emit loggedIn(); next(); return;
            }
            const QString c = steps->takeFirst(); rawSend(c);
            setupCb = [this, c, run, steps](const FtpReply &r) {
                if (c == "PROT P") { protP = r.ok(); if (!protP) emit log("PROT P refused - data connections will NOT be encrypted."); }
                if (c == "FEAT" && r.ok()) {
                    mlsd = r.text.toUpper().contains("MLSD") || r.text.toUpper().contains("MLST");
                    // servers that can list permissions (unix.mode) often leave it off by default: ask for it, so the
                    // Permissions dialog starts from the real mode
                    if (mlsd && r.text.toLower().contains("unix.mode")) steps->prepend("OPTS MLST type;size;modify;unix.mode;");
                }
                if (c == "PWD" && r.code == 257) { const int a = r.text.indexOf('"'), b = r.text.indexOf('"', a + 1); if (a >= 0 && b > a) { pwd = r.text.mid(a + 1, b - a - 1); emit pathChanged(pwd); } }
                (*run)();
            };
        };
        (*run)();
    }
    void updatePwd() {
        enqueueCmd("PWD", [this](const FtpReply &r) {
            const int a = r.text.indexOf('"'), b = r.text.indexOf('"', a + 1);
            if (r.code == 257 && a >= 0 && b > a) { pwd = r.text.mid(a + 1, b - a - 1); emit pathChanged(pwd); }
        }, true);
    }
    void onSslErrors(QSslSocket *s, const QList<QSslError> &errs) {
        QStringList w; for (const QSslError &e : errs) w << e.errorString();
        if (site.acceptSelfSigned) { emit log("Certificate problems accepted for this site (\"accept self-signed\" is on): " + w.join("; ")); s->ignoreSslErrors(); return; }
        const QSslCertificate c = s->peerCertificate();
        emit log("Certificate NOT trusted: " + w.join("; ") + (c.isNull() ? QString() : " - SHA-256 fingerprint " + QString(c.digest(QCryptographicHash::Sha256).toHex(':'))) +
                 ". If you trust this server, tick \"accept self-signed\" for it in the Site Manager.");
    }
    void onDisconnected() {
        const bool was = ready || stage != Stage::Off;
        ready = false; stage = Stage::Off; setupCb = nullptr; timeout->stop();
        if (cur) { FtpReply r; r.code = 426; r.text = "connection closed"; std::unique_ptr<Running> c = std::move(cur); if (c->data) c->data->abort(); if (c->file) { c->file->close(); delete c->file; } if (c->job.done) c->job.done(r); }
        for (const Job &j : jobs) if (j.done) { FtpReply r; r.code = 426; r.text = "connection closed"; j.done(r); }
        jobs.clear();
        if (was) { emit log("Disconnected from " + site.host + "."); emit disconnected(); }
    }
};

// -----------------------------
// FXP: server-to-server copy of one file. The destination opens a passive port, the source is told to
// send there (PORT), then STOR on the destination and RETR on the source run at the same time; it is
// done when BOTH servers report the transfer complete.
class FxpTransfer : public QObject {
    Q_OBJECT
public:
    FxpTransfer(FtpClient *src, FtpClient *dst, const QString &name, const QString &tag, QObject *parent) : QObject(parent), src(src), dst(dst), name(name), tag(tag) {}
    void start() {
        dst->enqueueCmd("PASV", [this](const FtpReply &r) {
            QRegularExpressionMatch m = QRegularExpression("(\\d+),(\\d+),(\\d+),(\\d+),(\\d+),(\\d+)").match(r.text);
            if (r.code != 227 || !m.hasMatch()) { fail("the destination server refused passive mode: " + r.text.trimmed()); return; }
            QString hostPort = QStringList{m.captured(1), m.captured(2), m.captured(3), m.captured(4), m.captured(5), m.captured(6)}.join(',');
            // a destination behind NAT announces a private address the source can't reach: use its public one
            const QHostAddress announced(QString("%1.%2.%3.%4").arg(m.captured(1), m.captured(2), m.captured(3), m.captured(4)));
            const QHostAddress pub = dst->peer();
            if (!pub.isNull() && pub.protocol() == QAbstractSocket::IPv4Protocol && announced != pub && !pub.isLoopback() &&
                (announced.isInSubnet(QHostAddress("10.0.0.0"), 8) || announced.isInSubnet(QHostAddress("172.16.0.0"), 12) || announced.isInSubnet(QHostAddress("192.168.0.0"), 16)))
                hostPort = pub.toString().replace('.', ',') + "," + m.captured(5) + "," + m.captured(6);
            src->enqueueCmd("PORT " + hostPort, [this](const FtpReply &r2) {
                if (!r2.ok()) { dst->enqueueCmd("ABOR", nullptr); fail("the source server refused to send to another server (PORT): " + r2.text.trimmed() + " - FXP has to be allowed on that server"); return; }
                dst->enqueueCmd("STOR " + name, [this](const FtpReply &r3) { dstDone = true; dstOk = r3.ok(); dstMsg = r3.text.trimmed(); if (!dstOk && !srcDone) src->abortCurrent(); finishIfBoth(); });
                src->enqueueCmd("RETR " + name, [this](const FtpReply &r4) { srcDone = true; srcOk = r4.ok(); srcMsg = r4.text.trimmed(); if (!srcOk && !dstDone) dst->abortCurrent(); finishIfBoth(); });
            });
        });
    }
signals:
    void finished(const QString &tag, bool ok, const QString &msg);
private:
    FtpClient *src, *dst; QString name, tag;
    bool srcDone = false, dstDone = false, srcOk = false, dstOk = false; QString srcMsg, dstMsg;
    void finishIfBoth() {
        if (!srcDone || !dstDone) return;
        const bool ok = srcOk && dstOk;
        emit finished(tag, ok, ok ? "done (server to server)" : "source: " + srcMsg + " | destination: " + dstMsg);
        deleteLater();
    }
    void fail(const QString &m) { emit finished(tag, false, m); deleteLater(); }
};

// -----------------------------
// One side of the window: your computer or a server
// Permissions: read/write/execute for owner, group and others, kept in sync with the octal number (755 ...)
class ChmodDialog : public QDialog {
public:
    QCheckBox *bits[9]; QLineEdit *octal;
    ChmodDialog(int mode, const QString &what, QWidget *parent) : QDialog(parent) {
        setWindowTitle("Permissions");
        auto v = new QVBoxLayout(this); v->addWidget(new QLabel(what));
        auto g = new QGridLayout; const char *who[3] = {"Owner", "Group", "Others"}, *what3[3] = {"Read", "Write", "Execute"};
        for (int c = 0; c < 3; c++) g->addWidget(new QLabel(QString("<b>%1</b>").arg(what3[c])), 0, c + 1, Qt::AlignCenter);
        for (int rr = 0; rr < 3; rr++) {
            g->addWidget(new QLabel(who[rr]), rr + 1, 0);
            for (int c = 0; c < 3; c++) { bits[rr * 3 + c] = new QCheckBox; g->addWidget(bits[rr * 3 + c], rr + 1, c + 1, Qt::AlignCenter);
                connect(bits[rr * 3 + c], &QCheckBox::toggled, this, [this] { syncFromBoxes(); }); }
        }
        v->addLayout(g);
        auto row = new QHBoxLayout; octal = new QLineEdit; octal->setMaxLength(4); octal->setValidator(new QRegularExpressionValidator(QRegularExpression("[0-7]{3,4}"), octal));
        row->addWidget(new QLabel("Number:")); row->addWidget(octal); v->addLayout(row);
        connect(octal, &QLineEdit::textEdited, this, [this] { syncFromNumber(); });
        auto bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        connect(bb, &QDialogButtonBox::accepted, this, &QDialog::accept); connect(bb, &QDialogButtonBox::rejected, this, &QDialog::reject); v->addWidget(bb);
        setMode(mode >= 0 ? mode : 0644);
    }
    int mode() const { bool ok = false; const int m = octal->text().toInt(&ok, 8); return ok ? m : -1; }
    void setMode(int m) { octal->setText(QString::number(m & 07777, 8).rightJustified(3, '0')); syncFromNumber(); }
private:
    bool busy = false;
    void syncFromBoxes() { if (busy) return; busy = true; int m = mode() & 07000; for (int i = 0; i < 9; i++) if (bits[i]->isChecked()) m |= 1 << (8 - i);
        octal->setText(QString::number(m, 8).rightJustified(3, '0')); busy = false; }
    void syncFromNumber() { if (busy) return; busy = true; const int m = mode(); if (m >= 0) for (int i = 0; i < 9; i++) bits[i]->setChecked(m & (1 << (8 - i))); busy = false; }
};

class Pane : public QWidget {
    Q_OBJECT
public:
    QString side;
    FtpClient *ftp = nullptr;
    QStackedWidget *stack; QTreeView *localView; QFileSystemModel *localModel; QTreeWidget *remoteView;
    QLineEdit *pathEdit; QLabel *title; QPushButton *btnUp, *btnRefresh, *btnMkdir, *btnDelete, *btnRename, *btnPerm, *btnLocal, *btnRemote;
    QVector<RemoteEntry> entries;

    explicit Pane(const QString &side, QWidget *parent = nullptr) : QWidget(parent), side(side) {
        auto v = new QVBoxLayout(this); v->setContentsMargins(4, 4, 4, 4); v->setSpacing(4);
        title = new QLabel("<b>" + side + "</b> - this computer"); v->addWidget(title);
        auto bar = new QHBoxLayout; bar->setSpacing(4);
        btnUp = new QPushButton("Up"); btnRefresh = new QPushButton("Refresh"); btnMkdir = new QPushButton("New folder");
        btnDelete = new QPushButton("Delete"); btnRename = new QPushButton("Rename"); btnPerm = new QPushButton("Permissions");
        btnLocal = new QPushButton("Computer"); btnRemote = new QPushButton("Server"); btnLocal->setCheckable(true); btnRemote->setCheckable(true);
        auto grp = new QButtonGroup(this); grp->addButton(btnLocal); grp->addButton(btnRemote); btnLocal->setChecked(true); btnRemote->setEnabled(false);
        for (QPushButton *b : {btnUp, btnRefresh, btnMkdir, btnDelete, btnRename, btnPerm}) bar->addWidget(b);
        bar->addStretch(); bar->addWidget(btnLocal); bar->addWidget(btnRemote);
        v->addLayout(bar);
        pathEdit = new QLineEdit; v->addWidget(pathEdit);
        stack = new QStackedWidget;
        localModel = new QFileSystemModel(this); localModel->setRootPath(QDir::homePath()); localModel->setFilter(QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden);
        localView = new QTreeView; localView->setModel(localModel); localView->setSelectionMode(QAbstractItemView::ExtendedSelection);
        localView->setSortingEnabled(true); localView->sortByColumn(0, Qt::AscendingOrder); localView->setColumnWidth(0, 260);
        remoteView = new QTreeWidget; remoteView->setHeaderLabels({"Name", "Size", "Modified"}); remoteView->setRootIsDecorated(false);
        remoteView->setSelectionMode(QAbstractItemView::ExtendedSelection); remoteView->setColumnWidth(0, 260);
        stack->addWidget(localView); stack->addWidget(remoteView);
        v->addWidget(stack, 1);
        setLocalDir(QDir::homePath());

        connect(localView, &QTreeView::doubleClicked, this, [this](const QModelIndex &i) { if (localModel->isDir(i)) setLocalDir(localModel->filePath(i)); });
        connect(remoteView, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *it) {
            const RemoteEntry e = entryOf(it); if (ftp && (e.isDir || e.isLink)) ftp->changeDir(e.name); });
        connect(pathEdit, &QLineEdit::returnPressed, this, [this] { if (isRemote()) { if (ftp) ftp->changeDir(pathEdit->text()); } else setLocalDir(pathEdit->text()); });
        connect(btnUp, &QPushButton::clicked, this, [this] { if (isRemote()) { if (ftp) ftp->cdUp(); } else { QDir d(localDir()); if (d.cdUp()) setLocalDir(d.absolutePath()); } });
        connect(btnRefresh, &QPushButton::clicked, this, [this] { if (isRemote()) { if (ftp) ftp->list(); } else setLocalDir(localDir()); });
        connect(btnMkdir, &QPushButton::clicked, this, [this] {
            bool ok = false; const QString n = QInputDialog::getText(this, "New folder", "Folder name:", QLineEdit::Normal, QString(), &ok);
            if (!ok || n.trimmed().isEmpty()) return;
            if (isRemote()) { if (ftp) ftp->makeDir(n.trimmed()); } else QDir(localDir()).mkdir(n.trimmed());
        });
        connect(btnDelete, &QPushButton::clicked, this, [this] { deleteSelected(); });
        connect(btnRename, &QPushButton::clicked, this, [this] { renameSelected(); });
        connect(btnPerm, &QPushButton::clicked, this, [this] { permissionsSelected(); });
        for (QAbstractItemView *view : {static_cast<QAbstractItemView *>(localView), static_cast<QAbstractItemView *>(remoteView)}) {   // right-click menu
            view->setContextMenuPolicy(Qt::CustomContextMenu);
            connect(view, &QWidget::customContextMenuRequested, this, [this, view](const QPoint &pt) {
                QMenu m; m.addAction("Permissions...", this, [this] { permissionsSelected(); });
                QMenu *quick = m.addMenu("Set permissions");
                quick->addAction("644  (normal file: owner writes, everyone reads)", this, [this] { permissionsSelected(0644); });
                quick->addAction("755  (folder or script: owner writes, everyone reads/runs)", this, [this] { permissionsSelected(0755); });
                quick->addAction("600  (private: only the owner)", this, [this] { permissionsSelected(0600); });
                m.addSeparator(); m.addAction("Rename...", this, [this] { renameSelected(); });
                m.addAction("Delete", this, [this] { deleteSelected(); }); m.exec(view->viewport()->mapToGlobal(pt)); });
        }
        connect(btnLocal, &QPushButton::clicked, this, [this] { showLocal(); });
        connect(btnRemote, &QPushButton::clicked, this, [this] { showRemote(); });
    }
    bool isRemote() const { return stack->currentWidget() == remoteView; }
    QString localDir() const { return localModel->filePath(localView->rootIndex()); }
    void setLocalDir(const QString &p) {
        if (!QFileInfo(p).isDir()) return;
        localView->setRootIndex(localModel->setRootPath(p)); pathEdit->setText(QDir::toNativeSeparators(p));
    }
    void showLocal() { stack->setCurrentWidget(localView); btnLocal->setChecked(true); title->setText("<b>" + side + "</b> - this computer"); pathEdit->setText(QDir::toNativeSeparators(localDir())); }
    void showRemote() {
        if (!ftp || !ftp->isReady()) return;
        stack->setCurrentWidget(remoteView); btnRemote->setChecked(true);
        title->setText(QString("<b>%1</b> - %2%3").arg(side, ftp->hostLabel().toHtmlEscaped(), ftp->siteInfo().tls ? " <span style='color:#7fd97f'>(TLS)</span>" : ""));
        pathEdit->setText(ftp->path());
    }
    void setEntries(const QVector<RemoteEntry> &es) {
        entries = es; remoteView->clear();
        const QIcon dirIcon = style()->standardIcon(QStyle::SP_DirIcon), fileIcon = style()->standardIcon(QStyle::SP_FileIcon), linkIcon = style()->standardIcon(QStyle::SP_FileLinkIcon);
        for (int i = 0; i < es.size(); i++) {
            const RemoteEntry &e = es[i];
            auto *it = new QTreeWidgetItem({e.name + (e.isLink && !e.target.isEmpty() ? " -> " + e.target : ""), e.isDir ? QString("<folder>") : humanSize(e.size), e.modified});
            it->setIcon(0, e.isLink ? linkIcon : e.isDir ? dirIcon : fileIcon); it->setData(0, Qt::UserRole, i);
            remoteView->addTopLevelItem(it);
        }
    }
    RemoteEntry entryOf(QTreeWidgetItem *it) const { const int i = it->data(0, Qt::UserRole).toInt(); return i >= 0 && i < entries.size() ? entries[i] : RemoteEntry(); }
    QVector<RemoteEntry> selectedRemote() const { QVector<RemoteEntry> out; for (QTreeWidgetItem *it : remoteView->selectedItems()) out << entryOf(it); return out; }
    QStringList selectedLocal() const {
        QStringList out; for (const QModelIndex &i : localView->selectionModel()->selectedRows(0)) out << localModel->filePath(i);
        return out;
    }
    void deleteSelected() {
        if (isRemote()) {
            const QVector<RemoteEntry> sel = selectedRemote(); if (sel.isEmpty() || !ftp) return;
            if (QMessageBox::question(this, "Delete", QString("Delete %1 item(s) on the server?\n(Folders must be empty.)").arg(sel.size())) != QMessageBox::Yes) return;
            for (const RemoteEntry &e : sel) ftp->removeEntry(e);
        } else {
            const QStringList sel = selectedLocal(); if (sel.isEmpty()) return;
            if (QMessageBox::question(this, "Delete", QString("Delete %1 item(s) from this computer?").arg(sel.size())) != QMessageBox::Yes) return;
            for (const QString &p : sel) { QFileInfo fi(p); if (fi.isDir()) QDir(p).removeRecursively(); else QFile::remove(p); }
        }
    }
    // Permissions of the selected item(s): SITE CHMOD on a server, the file system's permissions on this computer.
    // forcedMode >= 0 skips the dialog (used by the tests).
    void permissionsSelected(int forcedMode = -1) {
        if (isRemote()) {
            const QVector<RemoteEntry> sel = selectedRemote(); if (sel.isEmpty() || !ftp) return;
            int mode = forcedMode;
            if (mode < 0) { ChmodDialog d(sel[0].mode, sel.size() == 1 ? "Permissions of " + sel[0].name + (sel[0].mode < 0 ? " (the server didn't list them - 644 shown)" : "")
                                                                      : QString("Permissions of %1 items").arg(sel.size()), this);
                            if (d.exec() != QDialog::Accepted || d.mode() < 0) return;
                            mode = d.mode(); }
            for (const RemoteEntry &e : sel) ftp->chmodEntry(e.name, mode);
        } else {
            const QStringList sel = selectedLocal(); if (sel.isEmpty()) return;
            auto toMode = [](QFileDevice::Permissions p) { int m = 0; if (p & QFileDevice::ReadOwner) m |= 0400; if (p & QFileDevice::WriteOwner) m |= 0200; if (p & QFileDevice::ExeOwner) m |= 0100;
                if (p & QFileDevice::ReadGroup) m |= 040;
                if (p & QFileDevice::WriteGroup) m |= 020;
                if (p & QFileDevice::ExeGroup) m |= 010;
                if (p & QFileDevice::ReadOther) m |= 04;
                if (p & QFileDevice::WriteOther) m |= 02;
                if (p & QFileDevice::ExeOther) m |= 01;
                return m; };
            int mode = forcedMode;
            if (mode < 0) { ChmodDialog d(toMode(QFile(sel[0]).permissions()), sel.size() == 1 ? "Permissions of " + QFileInfo(sel[0]).fileName() : QString("Permissions of %1 items").arg(sel.size()), this);
                            if (d.exec() != QDialog::Accepted || d.mode() < 0) return;
                            mode = d.mode(); }
            QFileDevice::Permissions p;
            if (mode & 0400) p |= QFileDevice::ReadOwner | QFileDevice::ReadUser;
            if (mode & 0200) p |= QFileDevice::WriteOwner | QFileDevice::WriteUser;
            if (mode & 0100) p |= QFileDevice::ExeOwner | QFileDevice::ExeUser;
            if (mode & 040) p |= QFileDevice::ReadGroup;
            if (mode & 020) p |= QFileDevice::WriteGroup;
            if (mode & 010) p |= QFileDevice::ExeGroup;
            if (mode & 04) p |= QFileDevice::ReadOther;
            if (mode & 02) p |= QFileDevice::WriteOther;
            if (mode & 01) p |= QFileDevice::ExeOther;
            for (const QString &f : sel) QFile::setPermissions(f, p);
        }
    }
    void renameSelected() {
        bool ok = false;
        if (isRemote()) {
            const QVector<RemoteEntry> sel = selectedRemote(); if (sel.size() != 1 || !ftp) return;
            const QString n = QInputDialog::getText(this, "Rename", "New name:", QLineEdit::Normal, sel[0].name, &ok);
            if (ok && !n.trimmed().isEmpty() && n != sel[0].name) ftp->renameEntry(sel[0].name, n.trimmed());
        } else {
            const QStringList sel = selectedLocal(); if (sel.size() != 1) return;
            const QFileInfo fi(sel[0]);
            const QString n = QInputDialog::getText(this, "Rename", "New name:", QLineEdit::Normal, fi.fileName(), &ok);
            if (ok && !n.trimmed().isEmpty()) QFile::rename(sel[0], fi.dir().filePath(n.trimmed()));
        }
    }
};

// -----------------------------
// Quick connect widget
class QuickConnect : public QWidget {
    Q_OBJECT
public:
    QLineEdit *host, *user, *pass, *initialDir; QSpinBox *port; QCheckBox *tls, *selfSigned;
    QuickConnect(const QString &label, QWidget *p = nullptr) : QWidget(p) {
        auto l = new QHBoxLayout(this); l->setContentsMargins(0, 0, 0, 0); l->setSpacing(4);
        l->addWidget(new QLabel(label));
        host = new QLineEdit; host->setPlaceholderText("Host"); host->setMinimumWidth(110);
        port = new QSpinBox; port->setRange(1, 65535); port->setValue(21);
        user = new QLineEdit; user->setPlaceholderText("User"); user->setMaximumWidth(100);
        pass = new QLineEdit; pass->setPlaceholderText("Pass"); pass->setEchoMode(QLineEdit::Password); pass->setMaximumWidth(100);
        initialDir = new QLineEdit; initialDir->setPlaceholderText("Folder"); initialDir->setMaximumWidth(80);
        tls = new QCheckBox("TLS"); tls->setToolTip("FTPS: explicit TLS (AUTH TLS) for the login and the data");
        selfSigned = new QCheckBox("self-signed"); selfSigned->setToolTip("Accept a certificate that is not signed by a known authority (only for servers you trust)");
        for (QWidget *w : {static_cast<QWidget *>(host), static_cast<QWidget *>(port), static_cast<QWidget *>(user), static_cast<QWidget *>(pass),
                           static_cast<QWidget *>(initialDir), static_cast<QWidget *>(tls), static_cast<QWidget *>(selfSigned)}) l->addWidget(w);
    }
    Site site() const {
        Site s; s.host = host->text().trimmed(); s.port = quint16(port->value()); s.user = user->text(); s.pass = pass->text();
        s.initialDir = initialDir->text().trimmed(); s.tls = tls->isChecked(); s.acceptSelfSigned = selfSigned->isChecked(); return s;
    }
    void setSite(const Site &s) {
        host->setText(s.host); port->setValue(s.port); user->setText(s.user); pass->setText(s.pass); initialDir->setText(s.initialDir);
        tls->setChecked(s.tls); selfSigned->setChecked(s.acceptSelfSigned);
    }
};

// -----------------------------
// Site Manager Dialog
class SiteManagerDialog : public QDialog {
public:
    SiteManager *mgr; QuickConnect *qcLeft, *qcRight; std::function<void(bool)> connectSide;
    QListWidget *listSites;
    QLineEdit *editName, *editHost, *editUser, *editPass, *editInitialDir; QSpinBox *spinPort; QCheckBox *chkTls, *chkSelf;

    SiteManagerDialog(SiteManager *m, QuickConnect *left, QuickConnect *right, std::function<void(bool)> connectSide, QWidget *p = nullptr)
        : QDialog(p), mgr(m), qcLeft(left), qcRight(right), connectSide(connectSide) {
        setWindowTitle("Site Manager"); resize(680, 420);
        auto layout = new QHBoxLayout(this);
        listSites = new QListWidget;
        auto fl = new QFormLayout;
        editName = new QLineEdit; editHost = new QLineEdit; spinPort = new QSpinBox; spinPort->setRange(1, 65535); spinPort->setValue(21);
        editUser = new QLineEdit; editPass = new QLineEdit; editPass->setEchoMode(QLineEdit::Password);
        editInitialDir = new QLineEdit; editInitialDir->setPlaceholderText("/");
        chkTls = new QCheckBox("FTPS - explicit TLS (AUTH TLS)"); chkSelf = new QCheckBox("Accept a self-signed certificate (only servers you trust)");
        fl->addRow("Name:", editName); fl->addRow("Host:", editHost); fl->addRow("Port:", spinPort);
        fl->addRow("User:", editUser); fl->addRow("Pass:", editPass); fl->addRow("Folder:", editInitialDir);
        fl->addRow("", chkTls); fl->addRow("", chkSelf);
        auto btnNew = new QPushButton("New"), btnSave = new QPushButton("Save"), btnDel = new QPushButton("Delete");
        auto btnLeft = new QPushButton("Connect Left"), btnRight = new QPushButton("Connect Right"), btnClose = new QPushButton("Close");
        auto row1 = new QHBoxLayout; row1->addWidget(btnNew); row1->addWidget(btnSave); row1->addWidget(btnDel);
        auto row2 = new QHBoxLayout; row2->addWidget(btnLeft); row2->addWidget(btnRight); row2->addStretch(); row2->addWidget(btnClose);
        auto side = new QVBoxLayout; side->addLayout(fl); side->addLayout(row1); side->addStretch(); side->addLayout(row2);
        side->addWidget(new QLabel("<small>Saved in " + mgr->path().toHtmlEscaped() + "</small>"));
        layout->addWidget(listSites, 1); layout->addLayout(side, 2);
        reload();
        connect(listSites, &QListWidget::currentTextChanged, this, [this](const QString &n) { show(mgr->site(n)); });
        connect(btnNew, &QPushButton::clicked, this, [this] { listSites->clearSelection(); show(Site()); editName->setFocus(); });
        connect(btnSave, &QPushButton::clicked, this, [this] {
            const Site s = form();
            if (s.name.isEmpty() || s.host.isEmpty()) { QMessageBox::warning(this, "Site Manager", "A site needs a name and a host."); return; }
            mgr->saveSite(s); reload(s.name);
        });
        connect(btnDel, &QPushButton::clicked, this, [this] {
            if (!listSites->currentItem()) return;
            const QString n = listSites->currentItem()->text();
            if (QMessageBox::question(this, "Site Manager", "Delete the site \"" + n + "\"?") != QMessageBox::Yes) return;
            mgr->deleteSite(n); reload();
        });
        connect(btnLeft, &QPushButton::clicked, this, [this] { use(true); });
        connect(btnRight, &QPushButton::clicked, this, [this] { use(false); });
        connect(btnClose, &QPushButton::clicked, this, &QDialog::reject);
    }
    void reload(const QString &select = QString()) {
        listSites->clear();
        for (const Site &s : mgr->allSites()) listSites->addItem(s.name);
        const QList<QListWidgetItem *> f = listSites->findItems(select, Qt::MatchExactly);
        if (!f.isEmpty()) listSites->setCurrentItem(f.first()); else if (listSites->count()) listSites->setCurrentRow(0); else show(Site());
    }
    void show(const Site &s) {
        editName->setText(s.name); editHost->setText(s.host); spinPort->setValue(s.port); editUser->setText(s.user); editPass->setText(s.pass);
        editInitialDir->setText(s.initialDir); chkTls->setChecked(s.tls); chkSelf->setChecked(s.acceptSelfSigned);
    }
    Site form() const {
        Site s; s.name = editName->text().trimmed(); s.host = editHost->text().trimmed(); s.port = quint16(spinPort->value());
        s.user = editUser->text(); s.pass = editPass->text(); s.initialDir = editInitialDir->text().trimmed(); s.tls = chkTls->isChecked(); s.acceptSelfSigned = chkSelf->isChecked();
        return s;
    }
    void use(bool left) { (left ? qcLeft : qcRight)->setSite(form()); accept(); if (connectSide) connectSide(left); }
};

// -----------------------------
// MainWindow
class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow() {
        setWindowTitle("qFXP - FTP / FTPS / FXP client");
        resize(1280, 820);
        applyDarkTheme();
        siteMgr = new SiteManager(this);
        settings = new QSettings("qFXP", "qFXP", this);
        setupUi();
        loadLastSite();
        restoreGeometry(settings->value("Geometry").toByteArray());
        restoreState(settings->value("State").toByteArray());
    }
    // used by the buttons (and the self-test)
    Pane *paneL = nullptr, *paneR = nullptr;
    QuickConnect *qcLeft = nullptr, *qcRight = nullptr;
    QTreeWidget *queueView = nullptr; QPlainTextEdit *logView = nullptr;
    QComboBox *cmdSide = nullptr; QLineEdit *cmdEdit = nullptr;
    bool sendCommand(const QString &side, const QString &cmd) {        // the command box under the log
        Pane *pn = side == "L" ? paneL : paneR; QString why;
        if (!pn->ftp || !pn->ftp->isReady()) { logView->appendPlainText(QString("Command: the %1 pane is not connected to a server.").arg(side == "L" ? "left" : "right")); return false; }
        if (!pn->ftp->rawCommand(cmd, &why)) { logView->appendPlainText("Command not sent: " + why); return false; }
        return true;
    }
    void connectSide(bool left) {
        const Site s = (left ? qcLeft : qcRight)->site();
        if (s.host.isEmpty()) { statusBar()->showMessage("Enter a host first.", 4000); return; }
        saveLastSite(left);
        Pane *pane = left ? paneL : paneR;
        if (pane->ftp) { pane->ftp->disconnect(this); pane->ftp->disconnectFromHost(); pane->ftp->deleteLater(); pane->ftp = nullptr; }
        FtpClient *f = new FtpClient(this); pane->ftp = f;
        const QString who = left ? "[L] " : "[R] ";
        connect(f, &FtpClient::log, this, [this, who](const QString &m) { logView->appendPlainText(QTime::currentTime().toString("[hh:mm:ss] ") + who + m); });
        connect(f, &FtpClient::loggedIn, this, [this, pane, f, s] {
            pane->btnRemote->setEnabled(true); pane->showRemote();
            if (!s.initialDir.isEmpty()) f->changeDir(s.initialDir); else f->list();
            updateButtons();
        });
        connect(f, &FtpClient::pathChanged, this, [pane, f](const QString &p) { if (pane->ftp == f && pane->isRemote()) pane->pathEdit->setText(p); });
        connect(f, &FtpClient::listed, this, [pane, f](const QVector<RemoteEntry> &es) { if (pane->ftp == f) pane->setEntries(es); });
        connect(f, &FtpClient::disconnected, this, [this, pane, f] {
            if (pane->ftp != f) return;
            pane->btnRemote->setEnabled(false); pane->showLocal(); updateButtons();
        });
        connect(f, &FtpClient::progress, this, &MainWindow::onProgress);
        connect(f, &FtpClient::transferFinished, this, &MainWindow::onFinished);
        f->connectToHost(s);
        updateButtons();
    }
    void disconnectSide(bool left) { Pane *p = left ? paneL : paneR; if (p->ftp) p->ftp->disconnectFromHost(); }
    // copy the selection of one pane into the other pane's current folder
    void copySelection(bool leftToRight) {
        Pane *from = leftToRight ? paneL : paneR, *to = leftToRight ? paneR : paneL;
        const bool fr = from->isRemote(), tr = to->isRemote();
        if ((fr && (!from->ftp || !from->ftp->isReady())) || (tr && (!to->ftp || !to->ftp->isReady()))) { statusBar()->showMessage("Not connected.", 4000); return; }
        if (fr) {
            for (const RemoteEntry &e : from->selectedRemote()) {
                if (e.isDir) { logView->appendPlainText("Skipped folder " + e.name + " (folders are not copied - open it and select the files)."); continue; }
                const QString tag = newTag();
                if (tr) {                                                    // FXP
                    if (from->ftp == to->ftp) { logView->appendPlainText("Both panes show the same connection - nothing to do."); return; }
                    addQueueRow(tag, e.name, "FXP " + from->ftp->siteInfo().host + " -> " + to->ftp->siteInfo().host, e.size);
                    auto *x = new FxpTransfer(from->ftp, to->ftp, e.name, tag, this);
                    connect(x, &FxpTransfer::finished, this, &MainWindow::onFinished);
                    FtpClient *dst = to->ftp;
                    connect(x, &FxpTransfer::finished, this, [dst](const QString &, bool ok, const QString &) { if (ok) dst->list(); });
                    x->start();
                } else {                                                     // download
                    const QString local = QDir(to->localDir()).filePath(e.name);
                    if (QFileInfo::exists(local) && QMessageBox::question(this, "Download", e.name + " already exists here. Overwrite it?") != QMessageBox::Yes) continue;
                    addQueueRow(tag, e.name, "download from " + from->ftp->siteInfo().host, e.size);
                    from->ftp->download(e.name, local, e.size, tag);
                }
            }
        } else {
            for (const QString &p : from->selectedLocal()) {
                const QFileInfo fi(p);
                if (fi.isDir()) { logView->appendPlainText("Skipped folder " + fi.fileName() + " (folders are not copied - open it and select the files)."); continue; }
                const QString tag = newTag();
                if (tr) { addQueueRow(tag, fi.fileName(), "upload to " + to->ftp->siteInfo().host, fi.size()); to->ftp->upload(p, fi.fileName(), tag); }
                else {
                    const QString dest = QDir(to->localDir()).filePath(fi.fileName());
                    addQueueRow(tag, fi.fileName(), "copy on this computer", fi.size());
                    if (QFileInfo::exists(dest)) QFile::remove(dest);
                    const bool ok = QFile::copy(p, dest); onFinished(tag, ok, ok ? "done" : "copy failed");
                }
            }
        }
    }

private:
    SiteManager *siteMgr; QSettings *settings;
    QPushButton *btnConnectLeft, *btnConnectRight, *btnSiteMgr, *btnToRight, *btnToLeft;
    QHash<QString, QTreeWidgetItem *> queueRows; int tagN = 0;

    QString newTag() { return QString::number(++tagN); }
    void applyDarkTheme() {
        qApp->setStyle(QStyleFactory::create("Fusion"));
        QPalette p;
        p.setColor(QPalette::Window, QColor(45, 45, 48)); p.setColor(QPalette::WindowText, Qt::white);
        p.setColor(QPalette::Base, QColor(28, 28, 30)); p.setColor(QPalette::AlternateBase, QColor(45, 45, 48));
        p.setColor(QPalette::ToolTipBase, QColor(60, 60, 64)); p.setColor(QPalette::ToolTipText, Qt::white);
        p.setColor(QPalette::Text, Qt::white); p.setColor(QPalette::Button, QColor(58, 58, 62)); p.setColor(QPalette::ButtonText, Qt::white);
        p.setColor(QPalette::Link, QColor(42, 130, 218)); p.setColor(QPalette::Highlight, QColor(42, 130, 218)); p.setColor(QPalette::HighlightedText, Qt::black);
        p.setColor(QPalette::Disabled, QPalette::ButtonText, QColor(120, 120, 120)); p.setColor(QPalette::Disabled, QPalette::Text, QColor(120, 120, 120));
        qApp->setPalette(p);
    }
    void setupUi() {
        auto central = new QWidget; setCentralWidget(central);
        auto mainLayout = new QVBoxLayout(central); mainLayout->setContentsMargins(6, 6, 6, 6);
        auto top = new QVBoxLayout;
        auto r1 = new QHBoxLayout; qcLeft = new QuickConnect("Left:"); btnConnectLeft = new QPushButton("Connect"); auto discL = new QPushButton("Disconnect");
        r1->addWidget(qcLeft, 1); r1->addWidget(btnConnectLeft); r1->addWidget(discL);
        auto r2 = new QHBoxLayout; qcRight = new QuickConnect("Right:"); btnConnectRight = new QPushButton("Connect"); auto discR = new QPushButton("Disconnect");
        r2->addWidget(qcRight, 1); r2->addWidget(btnConnectRight); r2->addWidget(discR);
        btnSiteMgr = new QPushButton("Site Manager");
        auto r0 = new QHBoxLayout; r0->addWidget(btnSiteMgr); r0->addStretch();
        top->addLayout(r0); top->addLayout(r1); top->addLayout(r2);
        mainLayout->addLayout(top);

        auto split = new QSplitter(Qt::Horizontal);
        paneL = new Pane("Left"); paneR = new Pane("Right");
        auto mid = new QWidget; auto mv = new QVBoxLayout(mid); mv->setContentsMargins(2, 0, 2, 0);
        btnToRight = new QPushButton("→"); btnToLeft = new QPushButton("←");
        btnToRight->setToolTip("Copy the selection from the left pane into the right pane's folder (upload / download / FXP / copy)");
        btnToLeft->setToolTip("Copy the selection from the right pane into the left pane's folder (upload / download / FXP / copy)");
        for (QPushButton *b : {btnToRight, btnToLeft}) { b->setFixedWidth(46); b->setMinimumHeight(40); QFont f = b->font(); f.setPointSize(f.pointSize() + 6); b->setFont(f); }
        mv->addStretch(); mv->addWidget(btnToRight); mv->addWidget(btnToLeft); mv->addStretch();
        split->addWidget(paneL); split->addWidget(mid); split->addWidget(paneR); split->setStretchFactor(0, 1); split->setStretchFactor(2, 1);

        queueView = new QTreeWidget; queueView->setHeaderLabels({"#", "File", "What", "Size", "Progress", "Status"});
        queueView->setRootIsDecorated(false); queueView->setColumnWidth(0, 36); queueView->setColumnWidth(1, 220); queueView->setColumnWidth(2, 260);
        logView = new QPlainTextEdit; logView->setReadOnly(true);
        QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont); mono.setPointSize(9); logView->setFont(mono);
        logView->setStyleSheet("background-color: #1e1e1e; color: #d4d4d4; border: 1px solid #333;");
        auto logPage = new QWidget; auto lv = new QVBoxLayout(logPage); lv->setContentsMargins(0, 0, 0, 0); lv->addWidget(logView, 1);
        auto cmdRow = new QHBoxLayout; cmdSide = new QComboBox; cmdSide->addItems({"Left server", "Right server"});
        cmdEdit = new QLineEdit; cmdEdit->setPlaceholderText("FTP command for that server, e.g. SITE HELP, STAT, SIZE file.zip, SITE CHMOD 755 run.sh");
        auto cmdBtn = new QPushButton("Send");
        connect(cmdBtn, &QPushButton::clicked, this, [this] { if (sendCommand(cmdSide->currentIndex() == 0 ? "L" : "R", cmdEdit->text())) cmdEdit->clear(); });
        connect(cmdEdit, &QLineEdit::returnPressed, cmdBtn, &QPushButton::click);
        cmdRow->addWidget(cmdSide); cmdRow->addWidget(cmdEdit, 1); cmdRow->addWidget(cmdBtn); lv->addLayout(cmdRow);
        auto bottom = new QTabWidget; bottom->addTab(queueView, "Transfers"); bottom->addTab(logPage, "Log");
        auto vsplit = new QSplitter(Qt::Vertical); vsplit->addWidget(split); vsplit->addWidget(bottom); vsplit->setStretchFactor(0, 3); vsplit->setStretchFactor(1, 1);
        mainLayout->addWidget(vsplit, 1);
        statusBar()->showMessage("Ready");

        connect(btnConnectLeft, &QPushButton::clicked, this, [this] { connectSide(true); });
        connect(btnConnectRight, &QPushButton::clicked, this, [this] { connectSide(false); });
        connect(discL, &QPushButton::clicked, this, [this] { disconnectSide(true); });
        connect(discR, &QPushButton::clicked, this, [this] { disconnectSide(false); });
        connect(btnSiteMgr, &QPushButton::clicked, this, [this] { SiteManagerDialog dlg(siteMgr, qcLeft, qcRight, [this](bool l) { connectSide(l); }, this); dlg.exec(); });
        connect(btnToRight, &QPushButton::clicked, this, [this] { copySelection(true); });
        connect(btnToLeft, &QPushButton::clicked, this, [this] { copySelection(false); });
        updateButtons();
    }
    void updateButtons() {
        const bool l = paneL->ftp && paneL->ftp->isReady(), r = paneR->ftp && paneR->ftp->isReady();
        statusBar()->showMessage(QString("Left: %1   |   Right: %2%3").arg(l ? paneL->ftp->hostLabel() : QString("this computer"), r ? paneR->ftp->hostLabel() : QString("this computer"),
                                 l && r ? "   |   both connected: → / ← between the two server panes = FXP" : ""));
    }
    void addQueueRow(const QString &tag, const QString &file, const QString &what, qint64 size) {
        auto *it = new QTreeWidgetItem({tag, file, what, humanSize(size), "", "queued"});
        queueView->addTopLevelItem(it); queueRows[tag] = it; queueView->scrollToItem(it);
    }
    void onProgress(const QString &tag, qint64 done, qint64 total) {
        QTreeWidgetItem *it = queueRows.value(tag); if (!it) return;
        it->setText(4, total > 0 ? QString("%1 %").arg(done * 100 / total) : humanSize(done)); it->setText(5, "running");
    }
    void onFinished(const QString &tag, bool ok, const QString &msg) {
        QTreeWidgetItem *it = queueRows.value(tag); if (!it) return;
        if (ok) it->setText(4, "100 %");
        it->setText(5, ok ? msg : "FAILED: " + msg); it->setForeground(5, ok ? QColor(127, 217, 127) : QColor(255, 120, 110));
        logView->appendPlainText(QString("Transfer #%1 %2: %3").arg(tag, it->text(1), ok ? msg : "FAILED - " + msg));
        if (ok) { Pane *local = !paneL->isRemote() ? paneL : !paneR->isRemote() ? paneR : nullptr; if (local) local->setLocalDir(local->localDir()); }
    }
    void loadLastSite() {
        for (bool left : {true, false}) {
            settings->beginGroup(left ? "LastSiteLeft" : "LastSiteRight");
            Site s; s.host = settings->value("host").toString(); s.port = quint16(settings->value("port", 21).toInt()); s.user = settings->value("user").toString();
            s.pass = settings->value("pass").toString(); s.initialDir = settings->value("initialDir").toString();
            s.tls = settings->value("tls", false).toBool(); s.acceptSelfSigned = settings->value("selfSigned", false).toBool();
            settings->endGroup();
            (left ? qcLeft : qcRight)->setSite(s);
        }
    }
    void saveLastSite(bool left) {
        const Site s = (left ? qcLeft : qcRight)->site();
        settings->beginGroup(left ? "LastSiteLeft" : "LastSiteRight");
        settings->setValue("host", s.host); settings->setValue("port", s.port); settings->setValue("user", s.user); settings->setValue("pass", s.pass);
        settings->setValue("initialDir", s.initialDir); settings->setValue("tls", s.tls); settings->setValue("selfSigned", s.acceptSelfSigned);
        settings->endGroup();
    }
protected:
    void closeEvent(QCloseEvent *event) override {
        settings->setValue("Geometry", saveGeometry()); settings->setValue("State", saveState());
        for (Pane *p : {paneL, paneR}) if (p->ftp) p->ftp->disconnectFromHost();
        QMainWindow::closeEvent(event);
    }
};

// -----------------------------
#ifndef QFXP_NO_MAIN
int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QApplication::setOrganizationName("qFXP"); QApplication::setApplicationName("qFXP");
    if (!QSqlDatabase::isDriverAvailable("QSQLITE")) { QMessageBox::critical(nullptr, "Missing SQLite", "The Qt SQLite driver (QSQLITE) is missing."); return 1; }
    // splash: logo.png next to the program (on macOS also Contents/Resources); skipped if there is none
    QSplashScreen *splash = nullptr;
    for (const QString &p : {QApplication::applicationDirPath() + "/logo.png", QApplication::applicationDirPath() + "/../Resources/logo.png"}) {
        QPixmap pixmap(p); if (pixmap.isNull()) continue;
        pixmap.setDevicePixelRatio(qApp->devicePixelRatio());
        splash = new QSplashScreen(pixmap); splash->show();
        splash->showMessage("Loading...", Qt::AlignBottom | Qt::AlignHCenter, Qt::white);
        QTimer::singleShot(2000, splash, &QWidget::close);   // fallback
        app.processEvents(); break;
    }
    MainWindow w; w.show();
    if (splash) { splash->finish(&w); splash->deleteLater(); }
    return app.exec();
}
#endif

#include "main.moc"
