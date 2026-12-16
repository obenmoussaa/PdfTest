#!/bin/bash
###############################################################################
# Script de collecte - Audit de configuration Samba Active Directory
# ORNISEC - Prestation CH de Tourcoing
#
# USAGE :  sudo bash collecte_samba_ad.sh
#   (ou :  curl -s <url_github_raw> | sudo bash )
#
# - Lecture seule : ne MODIFIE rien sur le controleur de domaine.
# - Ne collecte AUCUN secret : pas de mots de passe, pas de /etc/shadow,
#   pas de cle privee TLS, pas de base de hachage.
# - Genere une archive .tar.gz a recuperer pour l'analyse.
###############################################################################

set -u

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] A executer en root :  sudo bash $0"
    exit 1
fi

HOST="$(hostname -s 2>/dev/null || echo samba-dc)"
STAMP="$(date +%Y%m%d_%H%M%S)"
OUT="/tmp/audit_samba_${HOST}_${STAMP}"
mkdir -p "$OUT"
LOG="$OUT/00_collecte.log"

echo "=== Collecte audit Samba AD | $HOST | $(date) ===" | tee "$LOG"

# Lance une commande, sauvegarde sa sortie dans un fichier, journalise OK/erreur
run() {
    local outfile="$OUT/$1"; shift
    { echo "### Commande : $*"; echo "### $(date)"; echo; "$@" 2>&1; } > "$outfile" 2>&1
    if [ $? -eq 0 ]; then echo "    [OK] $1" | tee -a "$LOG"
    else echo "    [!] $1 (erreur ou commande absente)" | tee -a "$LOG"; fi
}

copyf() {
    if [ -f "$1" ]; then cp "$1" "$OUT/$2" 2>/dev/null && echo "    [OK] $2" | tee -a "$LOG"
    else echo "    [--] $1 absent" | tee -a "$LOG"; fi
}

# Extrait un parametre calcule par testparm (valeur effective, defaut inclus)
param() { testparm -s --parameter-name "$1" 2>/dev/null; }

echo "--- 1. Systeme / OS ---" | tee -a "$LOG"
run "01_os-release.txt"     cat /etc/os-release
run "01_uname.txt"          uname -a
run "01_hostnamectl.txt"    hostnamectl
run "01_uptime.txt"         uptime
run "01_samba-version.txt"  samba-tool --version
run "01_paquets-samba.txt"  bash -c "dpkg -l 2>/dev/null | grep -i samba || rpm -qa 2>/dev/null | grep -i samba"

echo "--- 2. Horloge / NTP (critique pour Kerberos) ---" | tee -a "$LOG"
run "02_timedatectl.txt"    timedatectl
run "02_chrony-tracking.txt" bash -c "chronyc tracking 2>/dev/null || ntpq -p 2>/dev/null || echo 'chrony/ntp non disponibles'"
copyf /etc/chrony/chrony.conf   02_chrony.conf.txt
copyf /etc/ntp.conf             02_ntp.conf.txt

echo "--- 3. Configuration Samba ---" | tee -a "$LOG"
copyf /etc/samba/smb.conf   03_smb.conf.txt
copyf /etc/krb5.conf        03_krb5.conf.txt
copyf /etc/nsswitch.conf    03_nsswitch.conf.txt
run "03_testparm.txt"       testparm -s

echo "--- 4. Parametres de securite effectifs (smb.conf calcule) ---" | tee -a "$LOG"
{
  echo "### Parametres de securite effectifs (testparm)"; echo
  for p in "server signing" "client signing" "server min protocol" "client min protocol" \
           "ntlm auth" "lanman auth" "client lanman auth" "raw NTLMv2 auth" \
           "ldap server require strong auth" "server schannel" "tls enabled" \
           "smb encrypt" "restrict anonymous" "disable netbios" "log level" \
           "allow dcerpc auth level connect" "tls verify peer"; do
    printf "%-38s : %s\n" "$p" "$(param "$p")"
  done
} > "$OUT/04_parametres_securite.txt" 2>&1
echo "    [OK] 04_parametres_securite.txt" | tee -a "$LOG"

echo "--- 5. Domaine ---" | tee -a "$LOG"
run "05_domain-info.txt"       samba-tool domain info 127.0.0.1
run "05_domain-level.txt"      samba-tool domain level show
run "05_fsmo.txt"              samba-tool fsmo show
run "05_password-policy.txt"   samba-tool domain passwordsettings show
run "05_pso-list.txt"          samba-tool domain passwordsettings pso list

echo "--- 6. Comptes et groupes a privileges ---" | tee -a "$LOG"
run "06_users.txt"             samba-tool user list
run "06_groups.txt"            samba-tool group list
run "06_domain-admins.txt"     samba-tool group listmembers "Domain Admins"
run "06_enterprise-admins.txt" samba-tool group listmembers "Enterprise Admins"
run "06_schema-admins.txt"     samba-tool group listmembers "Schema Admins"
run "06_administrators.txt"    samba-tool group listmembers "Administrators"
run "06_computers.txt"         samba-tool computer list

echo "--- 7. GPO ---" | tee -a "$LOG"
run "07_gpo-listall.txt"       samba-tool gpo listall -H ldap://127.0.0.1

echo "--- 8. Replication / sante de la base ---" | tee -a "$LOG"
# drs showrepl : rapide, essentiel (etat de la replication)
run "08_drs-showrepl.txt"      samba-tool drs showrepl
# dbcheck et sysvolcheck : LOURDS sur un gros annuaire -> limites dans le temps
# (mettre DBCHECK=1 pour lancer le dbcheck complet, sinon il est saute)
if [ "${DBCHECK:-0}" = "1" ]; then
    run "08_dbcheck.txt"       timeout 600 samba-tool dbcheck
else
    echo "    [--] 08_dbcheck.txt saute (lancer avec DBCHECK=1 hors heures de prod)" | tee -a "$LOG"
    echo "dbcheck non execute (option DBCHECK=1 non activee - a lancer hors prod)." > "$OUT/08_dbcheck.txt"
fi
run "08_ntacl-sysvolcheck.txt" timeout 180 samba-tool ntacl sysvolcheck

echo "--- 9. DNS ---" | tee -a "$LOG"
run "09_dns-zonelist.txt"      samba-tool dns zonelist 127.0.0.1 -P

echo "--- 10. Durcissement OS ---" | tee -a "$LOG"
run "10_ports.txt"             bash -c "ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null"
run "10_services.txt"          bash -c "systemctl list-units --type=service --state=running 2>/dev/null"
run "10_iptables.txt"          iptables -L -n
run "10_nftables.txt"          nft list ruleset
run "10_ufw.txt"               ufw status verbose
run "10_fail2ban.txt"          fail2ban-client status
run "10_auditd.txt"            bash -c "systemctl is-active auditd 2>/dev/null; auditctl -s 2>/dev/null"
run "10_sshd-config.txt"       bash -c "grep -vE '^\s*#|^\s*$' /etc/ssh/sshd_config"
run "10_sudoers.txt"           bash -c "cat /etc/sudoers; echo '--- sudoers.d ---'; cat /etc/sudoers.d/* 2>/dev/null"
run "10_users-locaux.txt"      bash -c "awk -F: '\$3>=1000 || \$3==0 {print \$1, \$3, \$7}' /etc/passwd"
run "10_login-defs.txt"        bash -c "grep -vE '^\s*#|^\s*$' /etc/login.defs"

echo "--- 11. TLS / certificats (metadonnees uniquement, PAS les cles) ---" | tee -a "$LOG"
TLSDIR="/var/lib/samba/private/tls"
run "11_tls-ls.txt"            ls -la "$TLSDIR"
if [ -f "$TLSDIR/cert.pem" ]; then
    run "11_cert-details.txt"  openssl x509 -in "$TLSDIR/cert.pem" -noout -text
fi

echo "--- 12. Journalisation ---" | tee -a "$LOG"
run "12_logs-samba-ls.txt"     ls -la /var/log/samba/
run "12_loglevel.txt"          bash -c "grep -i 'log level' /etc/samba/smb.conf || echo 'log level non defini (defaut 0)'"

# --- Archive finale ---
ARCHIVE="/tmp/audit_samba_${HOST}_${STAMP}.tar.gz"
tar czf "$ARCHIVE" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null

echo "" | tee -a "$LOG"
echo "=== TERMINE ===" | tee -a "$LOG"
echo "Archive : $ARCHIVE" | tee -a "$LOG"
ls -lh "$ARCHIVE"
echo "A recuperer et transmettre a l'auditeur ORNISEC."
