#include "../interface/MainWindow.h"
#include "../core/security/AuthRepository.h"
#include "../database/FindingRepository.h"
#include <QApplication>
#include <QInputDialog>
#include <QMessageBox>
#include <QLineEdit>
#include <QIcon>

#ifndef ARGUS_VERSION
#define ARGUS_VERSION "0.0.0-dev"
#endif

int main(int argc,char **argv){
 QApplication app(argc,argv);app.setApplicationName("ARGUS Professional");app.setApplicationVersion(QStringLiteral(ARGUS_VERSION));app.setWindowIcon(QIcon(QStringLiteral(":/branding/argus-icon.png")));
 FindingRepository paths;Argus::AuthRepository auth(paths.path());QString error;
 if(!auth.initialize(&error)){QMessageBox::critical(nullptr,"Sécurité ARGUS","Initialisation des comptes impossible : "+error);return 1;}
 if(auth.userCount(&error)==0){
  QMessageBox::information(nullptr,"Première utilisation","Créez le compte administrateur initial. Conservez ses identifiants : ils sont nécessaires pour accéder à ARGUS.");
  bool ok=false;const QString username=QInputDialog::getText(nullptr,"Administrateur initial","Nom d'utilisateur :",QLineEdit::Normal,"admin",&ok);if(!ok||username.isEmpty())return 0;
  const QString password=QInputDialog::getText(nullptr,"Administrateur initial","Mot de passe (12 caractères minimum, majuscule, minuscule et chiffre) :",QLineEdit::Password,{},&ok);if(!ok)return 0;
  if(!auth.createUser(Argus::AuthSession{},username,password,"ADMIN",&error)){QMessageBox::critical(nullptr,"Création impossible",error);return 1;}
 }
 Argus::AuthSession session;bool authenticated=false;
 for(int attempt=0;attempt<5&&!authenticated;++attempt){
  bool ok=false;const QString username=QInputDialog::getText(nullptr,"Connexion ARGUS","Nom d'utilisateur :",QLineEdit::Normal,attempt==0?"admin":QString(),&ok);if(!ok)return 0;
  const QString password=QInputDialog::getText(nullptr,"Connexion ARGUS","Mot de passe :",QLineEdit::Password,{},&ok);if(!ok)return 0;
  authenticated=auth.authenticate(username,password,&session,&error);
  if(!authenticated)QMessageBox::warning(nullptr,"Connexion refusée",error+QString("\nTentatives restantes : %1").arg(4-attempt));
 }
 if(!authenticated)return 1;
 auto *window=createMainWindow(session);window->show();return app.exec();
}
