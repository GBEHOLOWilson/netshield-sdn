# NetShield SDN

Système de détection et d'isolation automatique des machines compromises, conçu et validé sur l'infrastructure réseau réelle du **Ministère du Travail et de la Fonction Publique (MTFP), Cotonou**, dans le cadre d'un stage Cybersécurité & SDN (février–avril 2025).

> Ce projet a fait l'objet d'un mémoire de fin de formation co-signé avec TCHEDE Godwin Erioluwa (Institut Universitaire Les Cours Sonou, 2025-2026). Le code de ce dépôt correspond à la partie développée individuellement par GBEHOLO Mahouna Gajhor Wilson.

## Résultats mesurés

| Métrique | Valeur |
|---|---|
| Taux de détection | **98 %** |
| Faux positifs | 2,1 % (sur 100 tests) |
| Temps de réaction avant | 15 – 180 minutes (intervention manuelle) |
| Temps de réaction après | **1,38 seconde** en moyenne |
| Stratégies d'isolation | 6 (voir ci-dessous) |
| Taille de l'orchestrateur | ~4 300 lignes de Python |

## Architecture

```
Trafic réseau
     │
     ▼
Suricata 7.0 (IDS/IPS) — règles locales, détection ping/scan, DDoS,
     │                    brute force, C2/malware, ransomware
     ▼
sdn_quarantaine.py — orchestrateur (dashboard Flask)
     │   • Classifie l'attaque (SID Suricata → catégorie)
     │   • Détermine la stratégie de réponse
     │   • Identifie le port physique de la machine (table MAC/ARP du switch)
     │
     ├──► Switch TP-Link TL600G-28PS (Netmiko/Telnet)
     │        → bascule le port en VLAN 666 (quarantaine)
     │        → active un port de secours pour ne pas couper l'utilisateur
     │
     ├──► netshield_agent_windows.py (déployé sur chaque poste : SSH → Samba → lien HTTP)
     │        → écran d'alerte plein écran sur la machine isolée
     │
     └──► Bot Telegram — notification temps réel (attaquant, victime, signature, port)
```

## Les 6 stratégies d'isolation

Déterminées selon que la source/destination de l'attaque est locale, externe, ou un équipement protégé (serveur SDN, switch, gateway) :

1. **DUAL_QUARANTINE** — attaquant et victime locaux → isolation des deux
2. **ISOLATE_ATTACKER** — attaquant local, victime externe → isolation de l'attaquant
3. **PROTECT_VICTIM** — attaquant externe, victime locale → protection de la victime
4. **SERVER_LOCAL_ATTACK** — un poste local attaque un serveur protégé → isolation de l'attaquant uniquement
5. **SERVER_EXTERNAL_ATTACK** — un serveur protégé attaqué depuis l'extérieur → journalisation (aucune action possible côté switch sur une IP externe)
6. **EXTERNAL_ONLY** — attaquant et cible externes → journalisation uniquement

## Fichiers

| Fichier | Rôle |
|---|---|
| `sdn_quarantaine.py` | Orchestrateur principal : réception/classification des alertes Suricata, décision de stratégie, pilotage du switch, dashboard Flask, alertes Telegram, déploiement automatique de l'agent |
| `netshield_agent_windows.py` | Agent Windows (compilable en `.exe` via PyInstaller) : reçoit les notifications de l'orchestrateur et affiche un écran d'alerte plein écran sur la machine isolée |
| `alerte_securite.py` | Version autonome de l'écran d'alerte, pilotable en ligne de commande (démonstration / tests visuels sans le reste de la chaîne) |

## Installation

```bash
pip install -r requirements.txt
```

Variables d'environnement nécessaires (aucune valeur par défaut sensible n'est incluse dans le code) :

```
SWITCH_HOST=192.168.0.1
SWITCH_USER=admin
SWITCH_PASS=...
SWITCH_SECRET=...
TELEGRAM_TOKEN=...
TELEGRAM_CHAT_ID=...
```

## Périmètre et avertissement

Ce projet a été conçu pour un déploiement précis (switch TP-Link TL600G-28PS, plan d'adressage et VLANs du réseau du MTFP) — la configuration réseau (IPs, ports, VLANs) est à adapter pour tout autre environnement.

Le déploiement automatique de l'agent (`deploy_agent_all()`) teste une liste d'identifiants par défaut courants (SSH) sur les machines découvertes du réseau **surveillé et administré par l'auteur** dans le cadre du stage — ce n'est pas un outil d'intrusion, mais un mécanisme de déploiement d'agent de supervision sur un parc dont l'administration était autorisée. À adapter/retirer pour tout usage hors de ce contexte précis.

## Stack technique

`Suricata 7.0` `Python` `Flask` `Netmiko` `Paramiko/SSH` `SNMP` `LLDP` `Telegram Bot API` `DHCP/Samba`

---

*Auteur : Mahouna Gajhor Wilson GBEHOLO — [github.com/GBEHOLOWilson](https://github.com/GBEHOLOWilson)*
