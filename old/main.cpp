// main.cpp
// Qt 5.12 demo: Dual-pane FTP/FXP client with Quick Connect + Site Manager
// Educational purposes only — plain FTP, no TLS, minimal error handling.

#include <QtWidgets>
#include <QtNetwork>
#include <QtSql>

// -----------------------------
// Site record
struct Site {
    int id = -1;
    QString name;
    QString host;
    quint16 port = 21;
    QString user;
    QString pass;
};

// -----------------------------
// Site Manager using SQLite
class SiteManager : public QObject {
    Q_OBJECT
public:
    SiteManager(QObject *parent=nullptr) : QObject(parent) {
        QSqlDatabase db = QSqlDatabase::addDatabase("QSQLITE");
        db.setDatabaseName("sites.db");
        if (!db.open()) {
            qWarning() << "Failed to open sqlite db:" << db.lastError().text();
        } else {
            QSqlQuery q;
            q.exec("CREATE TABLE IF NOT EXISTS sites (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, host TEXT, port INTEGER, user TEXT, pass TEXT)");
        }
    }

    QList<Site> allSites() {
        QList<Site> out;
        QSqlQuery q("SELECT id, name, host, port, user, pass FROM sites");
        while (q.next()) {
            Site s;
            s.id = q.value(0).toInt();
            s.name = q.value(1).toString();
            s.host = q.value(2).toString();
            s.port = q.value(3).toInt();
            s.user = q.value(4).toString();
            s.pass = q.value(5).toString();
            out << s;
        }
        return out;
    }

    bool addSite(const Site &s) {
        QSqlQuery q;
        q.prepare("INSERT INTO sites(name,host,port,user,pass) VALUES(:n,:h,:p,:u,:pw)");
        q.bindValue(":n", s.name);
        q.bindValue(":h", s.host);
        q.bindValue(":p", s.port);
        q.bindValue(":u", s.user);
        q.bindValue(":pw", s.pass);
        return q.exec();
    }
};

// -----------------------------
// Minimal FTP client
class FtpClient : public QObject {
    Q_OBJECT
public:
    explicit FtpClient(QObject *parent=nullptr) : QObject(parent) {
        ctrl = new QTcpSocket(this);
        connect(ctrl, &QTcpSocket::readyRead, this, &FtpClient::onControlReady);
        connect(ctrl, &QTcpSocket::connected, this, &FtpClient::onConnected);
        connect(ctrl, &QTcpSocket::disconnected, this, &FtpClient::onDisconnected);
    }

    void connectToHost(const QString &host, quint16 port=21) {
        buffer.clear();
        ctrl->connectToHost(host, port);
    }
    void login(const QString &user, const QString &pass) {
        username=user; password=pass;
    }
    void list() {
        pending="LIST";
        enterPassive([this](QTcpSocket *d){
            if (!d) return;
            connect(d,&QTcpSocket::readyRead,this,[this,d](){
                dataBuffer.append(d->readAll());
            });
            connect(d,&QTcpSocket::disconnected,this,[this,d](){
                QStringList lines=QString::fromUtf8(dataBuffer).split("\r\n",QString::SkipEmptyParts);
                dataBuffer.clear();
                d->deleteLater();
                emit remoteListReady(lines);
            });
            send("LIST");
        });
    }
    void download(const QString &r, const QString &local) {
        enterPassive([this,r,local](QTcpSocket *d){
            if (!d) return;
            QFile *f=new QFile(local);
            if (!f->open(QIODevice::WriteOnly)) { delete f; return; }
            connect(d,&QTcpSocket::readyRead,this,[d,f](){ f->write(d->readAll()); });
            connect(d,&QTcpSocket::disconnected,this,[this,d,f](){
                f->close(); delete f; d->deleteLater(); emit transferDone();
            });
            send("RETR "+r);
        });
    }
    void upload(const QString &local, const QString &remote) {
        QFile *f=new QFile(local);
        if(!f->open(QIODevice::ReadOnly)){ delete f; return; }
        enterPassive([this,f,remote](QTcpSocket *d){
            if(!d){ delete f; return;}
            connect(d,&QTcpSocket::connected,this,[d,f](){
                while(!f->atEnd()){ d->write(f->read(16384)); d->flush(); }
                d->disconnectFromHost();
            });
            connect(d,&QTcpSocket::disconnected,this,[this,d,f](){
                f->close(); delete f; d->deleteLater(); emit transferDone();
            });
            send("STOR "+remote);
        });
    }

    static void fxpTransfer(FtpClient *src,FtpClient *dst,const QString &fname) {
        dst->send("PASV",[src,dst,fname](const QString &resp){
            QRegExp rx("(\\d+),(\\d+),(\\d+),(\\d+),(\\d+),(\\d+)");
            if(rx.indexIn(resp)==-1){qWarning()<<"PASV parse fail";return;}
            QString h=QString("%1.%2.%3.%4").arg(rx.cap(1)).arg(rx.cap(2)).arg(rx.cap(3)).arg(rx.cap(4));
            int p=rx.cap(5).toInt()*256+rx.cap(6).toInt();
            QStringList parts=h.split('.');
            QString portCmd=QString("PORT %1,%2,%3,%4,%5,%6")
                .arg(parts[0]).arg(parts[1]).arg(parts[2]).arg(parts[3]).arg(p/256).arg(p%256);
            src->send(portCmd,[src,dst,fname](const QString&){
                dst->send("STOR "+fname,[src,fname](const QString&){ src->send("RETR "+fname); });
            });
        });
    }

signals:
    void loggedIn();
    void remoteListReady(QStringList);
    void transferDone();

private:
    QTcpSocket *ctrl;
    QByteArray buffer,dataBuffer;
    QString username,password,pending;
    std::function<void(const QString&)> replyCb;

    void send(const QString &cmd,std::function<void(const QString&)> cb=nullptr){
        ctrl->write((cmd+"\r\n").toUtf8()); ctrl->flush(); replyCb=cb;
    }
    void enterPassive(std::function<void(QTcpSocket*)> cb){
        send("PASV",[this,cb](const QString &resp){
            QRegExp rx("(\\d+),(\\d+),(\\d+),(\\d+),(\\d+),(\\d+)");
            if(rx.indexIn(resp)==-1){ cb(nullptr); return;}
            QString host=QString("%1.%2.%3.%4").arg(rx.cap(1)).arg(rx.cap(2)).arg(rx.cap(3)).arg(rx.cap(4));
            int p=rx.cap(5).toInt()*256+rx.cap(6).toInt();
            QTcpSocket *d=new QTcpSocket(this);
            d->connectToHost(host,p);
            QTimer::singleShot(200,this,[d,cb](){ cb(d); });
        });
    }
    void handle(const QString &s){
        if(s.startsWith("220")&&!username.isEmpty()) send("USER "+username);
        if(s.startsWith("331")) send("PASS "+password);
        if(s.startsWith("230")) emit loggedIn();
        if(replyCb){ auto h=replyCb; replyCb=nullptr; h(s); }
    }
private slots:
    void onControlReady(){
        buffer.append(ctrl->readAll());
        while(buffer.contains("\r\n")){
            int i=buffer.indexOf("\r\n");
            QByteArray line=buffer.left(i); buffer.remove(0,i+2);
            handle(QString::fromUtf8(line));
        }
    }
    void onConnected(){}
    void onDisconnected(){}
};

// -----------------------------
// Quick connect widget
class QuickConnect : public QWidget {
    Q_OBJECT
public:
    QLineEdit *host,*user,*pass; QSpinBox *port; QPushButton *btn;
    QuickConnect(const QString &label,QWidget *p=nullptr):QWidget(p){
        auto l=new QHBoxLayout(this);
        l->addWidget(new QLabel(label));
        host=new QLineEdit; host->setPlaceholderText("Host");
        port=new QSpinBox; port->setRange(1,65535); port->setValue(21);
        user=new QLineEdit; user->setPlaceholderText("User");
        pass=new QLineEdit; pass->setPlaceholderText("Pass"); pass->setEchoMode(QLineEdit::Password);
        btn=new QPushButton("Connect");
        l->addWidget(host); l->addWidget(port); l->addWidget(user); l->addWidget(pass); l->addWidget(btn);
    }
signals: void connectRequest(QString,quint16,QString,QString);
};

// -----------------------------
// MainWindow
class MainWindow:public QMainWindow{
    Q_OBJECT
public:
    MainWindow(){
        resize(1100,600);
        setWindowTitle("Qt FTP/FXP Demo");
        siteMgr=new SiteManager(this);

        auto central=new QWidget; setCentralWidget(central);
        auto v=new QVBoxLayout(central);

        qcLeft=new QuickConnect("Left");
        qcRight=new QuickConnect("Right");
        v->addWidget(qcLeft); v->addWidget(qcRight);

        auto h=new QHBoxLayout; v->addLayout(h,1);

        leftStack=new QStackedWidget;
        localModel=new QFileSystemModel(this);
        localModel->setRootPath(QDir::homePath());
        localView=new QTreeView; localView->setModel(localModel);
        localView->setRootIndex(localModel->index(QDir::homePath()));
        localView->setSelectionMode(QAbstractItemView::ExtendedSelection);
        remoteLeft=new QTreeWidget; remoteLeft->setHeaderLabels({"Name","Size"});
        leftStack->addWidget(localView);
        leftStack->addWidget(remoteLeft);
        h->addWidget(leftStack,1);

        remoteRight=new QTreeWidget; remoteRight->setHeaderLabels({"Name","Size"});
        h->addWidget(remoteRight,1);

        fxpBox=new QWidget; auto fh=new QHBoxLayout(fxpBox);
        btnFXP_LR=new QPushButton("FXP →");
        btnFXP_RL=new QPushButton("← FXP");
        fh->addWidget(btnFXP_LR); fh->addWidget(btnFXP_RL);
        v->addWidget(fxpBox);
        fxpBox->hide();

        connect(qcLeft->btn,&QPushButton::clicked,this,[this](){
            connectSite(true,qcLeft->host->text(),qcLeft->port->value(),qcLeft->user->text(),qcLeft->pass->text());
        });
        connect(qcRight->btn,&QPushButton::clicked,this,[this](){
            connectSite(false,qcRight->host->text(),qcRight->port->value(),qcRight->user->text(),qcRight->pass->text());
        });
        connect(btnFXP_LR,&QPushButton::clicked,this,&MainWindow::fxpLtoR);
        connect(btnFXP_RL,&QPushButton::clicked,this,&MainWindow::fxpRtoL);
    }
private:
    SiteManager *siteMgr;
    QuickConnect *qcLeft,*qcRight;
    QStackedWidget *leftStack;
    QFileSystemModel *localModel; QTreeView *localView;
    QTreeWidget *remoteLeft,*remoteRight;
    QWidget *fxpBox; QPushButton *btnFXP_LR,*btnFXP_RL;
    FtpClient *ftpL=nullptr,*ftpR=nullptr;

    void connectSite(bool left,const QString&h,int p,const QString&u,const QString&pw){
        FtpClient *f=new FtpClient(this);
        if(left) ftpL=f; else ftpR=f;
        connect(f,&FtpClient::loggedIn,this,[this,left](){
            if(left){ leftStack->setCurrentWidget(remoteLeft); }
            updateMode();
        });
        connect(f,&FtpClient::remoteListReady,this,[this,left](QStringList ls){
            QTreeWidget *tw=left?remoteLeft:remoteRight;
            tw->clear();
            for(auto &l:ls){
                QStringList parts=l.split(QRegExp("\\s+"),QString::SkipEmptyParts);
                if(parts.isEmpty()) continue;
                QTreeWidgetItem *it=new QTreeWidgetItem({parts.last(), parts.value(4)});
                tw->addTopLevelItem(it);
            }
        });
        f->connectToHost(h,p); f->login(u,pw);
    }

    void updateMode(){
        if(ftpL && ftpR) fxpBox->show(); else fxpBox->hide();
        if(!ftpL) leftStack->setCurrentWidget(localView);
    }

    void fxpLtoR(){
        auto items=remoteLeft->selectedItems();
        if(items.isEmpty()) return;
        FtpClient::fxpTransfer(ftpL,ftpR,items.first()->text(0));
    }
    void fxpRtoL(){
        auto items=remoteRight->selectedItems();
        if(items.isEmpty()) return;
        FtpClient::fxpTransfer(ftpR,ftpL,items.first()->text(0));
    }
};

// -----------------------------
int main(int argc,char**argv){
    QApplication app(argc,argv);
    if(!QSqlDatabase::isDriverAvailable("QSQLITE")){
        QMessageBox::critical(nullptr,"Missing SQLite","QSQLITE driver missing");
        return 1;
    }
    MainWindow w; w.show();
    return app.exec();
}

#include "main.moc"
