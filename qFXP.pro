# qFXP - FTP / FTPS / FXP client (Qt 5.12+ or Qt 6). Build: qmake qFXP.pro && make
QT       += core gui widgets network sql
CONFIG   += c++14
TARGET    = qFXP
SOURCES  += main.cpp
# Qt's TLS needs OpenSSL at run time (Qt 5: libssl/libcrypto 1.1, found automatically on most systems;
# macOS: brew install openssl@1.1 - or use a Qt built with Secure Transport).
macx: ICON =
