#include <QCoreApplication>
#include <QProcess>
#include <QJsonDocument>
#include <QJsonArray>
#include <QDebug>

int main(int argc, char *argv[]) {
    QCoreApplication a(argc, argv);
    QProcess p;
    p.start("/usr/bin/python3", QStringList() << "/home/cat-operator/Рабочий стол/zen-cpp/fetch_nodes.py");
    p.waitForFinished();
    QByteArray data = p.readAllStandardOutput();
    QJsonDocument doc = QJsonDocument::fromJson(data);
    qDebug() << "Parsed array size:" << doc.array().size();
    if (doc.array().size() == 0) qDebug() << "Raw data:" << data;
    return 0;
}
