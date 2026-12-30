# OpenIntel - Advanced OSINT Toolkit
# Kapsamlı OSINT ve veri topluğu araç seti
# Desteklenen sistem: Kali Linux, Ubuntu, Debian, Arch ve diğer Linux distribütülleri
# Windows ve macOS üzerinden de Python 3 ile çalışabilir.

__version__ = "2.0.0"
__description__ = "Gelişmiş OSINT ve veri topluğu araç seti"

import sys
import os
import argparse
import platform
import json
import re
import subprocess
from datetime import datetime


def print_banner():
    """OpenIntel uygulaması bannerı."""
    print("""
    ╔══════════════════════════════════════════════════════════════════════╗
    ║                                                                     ║
    ║   🔬  OPENINTEL - GELİŞMİŞ OSINT TOOLKIT                           ║
    ║   Version: 2.0.0                                                     ║
    ║   Platform: Linux-compatible (Kali, Ubuntu, Arch, vb.)              ║
    ║                                                                     ║
    ║   Özellikler: IP, Telefon, Görsel, Eposta, Metadata, Network         ║
    ║                                                                     ║
    ║   ⚠︈  Sadece yetkili kullanım için!                                  ║
    ║                                                                     ║
    ╚══════════════════════════════════════════════════════════════════════╝
    """)

    # Sistem bilgisini göster
    system = platform.system()
    print(f"   Sistem: {system}")
    if system == 'Linux':
        print("   🐧 Kali Linux uyumlu modu aktif")


# ============================================================================
# MODÜL FONKSİYONLARI - Core intelligence gathering modules
# ============================================================================

def import_module_safe(module_name):
    """Modulu güvenli bir şekilde içeri aktar, yoksa None döndür."""
    try:
        __import__(module_name)
        return __import__(module_name)
    except ImportError:
        return None


# --- IP Modülü ---
def get_host_info(ip=None):
    """IP adresi için hostname ve temel bilgi getir."""
    import socket
    if ip is None:
        try:
            ip = subprocess.check_output(['hostname', '-I']
                                          ).decode().split()[0].strip()
        except:
            ip = '127.0.0.1'

    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return {'ip': ip, 'hostname': hostname, 'success': True}
    except socket.herror:
        return {'ip': ip, 'hostname': 'Bulunamadı', 'success': False}


def get_public_ip():
    """Dış IP adresini belirlemek için dış hizmetler kullan."""
    services = [
        'https://api64.ipify.org',
        'https://ifconfig.me/ip',
        'https://api.ipify.org'
    ]
    for service in services:
        try:
            import urllib.request
            req = urllib.request.Request(service, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.read().decode('utf-8').strip()
        except:
            continue
    return None


def get_ip_isp_asn(ip):
    """IP adresi için ISP ve ASN bilgisini getir (WHOIS üzerinden)."""
    try:
        result = subprocess.run(
            ['whois', ip],
            capture_output=True, text=True, timeout=10
        )
        whois_data = result.stdout

        # ASN bilgisi
        asn = 'Bulunamadı'
        isp = 'Bulunamadı'

        # WHOIS verisinden ASN çıkar
        asn_match = re.search(r'AS([0-9]+)', whois_data)
        if asn_match:
            asn = f"AS{asn_match.group(1)}"

        # ISP/Org bilgisi
        org_match = re.search(r'org:.+?\n', whois_data, re.IGNORECASE)
        if org_match:
            isp = org_match.group(0).replace('org:', '').strip()

        # Country bilgisi
        country_match = re.search(r'country:.+?\n', whois_data, re.IGNORECASE)
        country = country_match.group(0).replace('country:', '').strip() if country_match else 'Bilinmiyor'

        return {
            'ip': ip,
            'isp': isp,
            'asn': asn,
            'country': country,
            'success': True
        }
    except Exception as e:
        return {'error': str(e), 'ip': ip, 'success': False}


# --- Telefon Modülü ---
def validate_phone(phone):
    """Telefon numarasını validate et ve kategorize et."""
    import re
    digits = re.sub(r'\D', '', phone)
    result = {'valid': 7 <= len(digits) <= 15, 'digits': digits, 'number': phone}

    country_codes = {
        '1': 'ABD/Kanada', '44': 'İstanbul/Britanya', '91': 'Hindistan',
        '33': 'Fransa', '39': 'İtalya', '49': 'Almanya', '81': 'Japonya',
        '55': 'Brezilya', '61': 'Avustralya', '52': 'Meksika',
        '54': 'Arjantin', '56': 'Chile', '57': 'Kolkata', '51': 'Peru',
        '62': 'Endonezya', '63': 'Filipinler', '84': 'Vietnam',
        '20': 'Mısır', '212': 'Fas', '216': 'Tunus', '218': 'Libya',
        '220': 'Gambiya', '221': 'Senegal', '225': 'Yeleme', '233': 'Gana',
        '234': 'Nigeria', '237': 'Kamerun', '255': 'Tanzanya'
    }

    for code, country in country_codes.items():
        if digits.startswith(code):
            result['country_code'] = country
            break
    else:
        result['country_code'] = 'Bilinmiyor'

    return result


# --- Görsel Modülü ---
def extract_exif(image_path):
    """Resimden EXIF meta verilerini çıkar."""
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS

        img = Image.open(image_path)
        exif_data = img._getexif()

        if not exif_data:
            return {'error': 'EXIF verisi bulunamadı', 'success': False}

        metadata = {}
        for tag_id, value in exif_data.items():
            tag_name = TAGS.get(tag_id, tag_id)
            if tag_name in ['DateTime', 'DateTimeOriginal', 'DateTimeDigitized']:
                metadata[tag_name] = str(value)
            elif tag_name in ['GPSInfo']:
                metadata['gps'] = _parse_gps(value)
            else:
                metadata[tag_name] = value

        # Dosya bilgisi
        stat = os.stat(image_path)
        metadata['filename'] = os.path.basename(image_path)
        metadata['file_size'] = stat.st_size
        metadata['modified'] = datetime.fromtimestamp(stat.st_mtime).isoformat()

        metadata['success'] = True
        return metadata

    except ImportError:
        return {'error': 'PIL/Pillow yüklü değil', 'success': False}
    except Exception as e:
        return {'error': str(e), 'success': False}


def _parse_gps(gps_info):
    """GPS koordinatlarını parse et."""
    try:
        ref = gps_info.get(1, '')  # Latitude reference
        lat = _convert_to_degrees(gps_info.get(2, []))
        lon = _convert_to_degrees(gps_info.get(4, []))
        if ref.startswith('S'):
            lat = -lat
        if ref.startswith('W'):
            lon = -lon
        return {'latitude': lat, 'longitude': lon}
    except:
        return {'error': 'GPS parse edilemedi'}


def _convert_to_degrees(coords):
    """GPS koordinatlarını ondalık dereceye çevir."""
    try:
        degrees = coords[0]
        minutes = coords[1]
        seconds = coords[2]
        return round(degrees + minutes / 60.0 + seconds / 3600.0, 6)
    except:
        return 0.0


# --- Eposta Modülü ---
def analyze_email(email):
    """Eposta adresi analizi."""
    if not email or '@' not in email:
        return {'valid': False, 'error': 'Geçersiz eposta formatı'}

    parts = email.split('@')
    if len(parts) != 2:
        return {'valid': False, 'error': 'Çok @ işareti'}

    username, domain = parts
    is_gmail = domain.lower() in ['gmail.com', 'googlemail.com']

    format_checks = {
        'has_dot': '.' in username,
        'has_plus': '+' in username,
        'has_underscore': '_' in username,
        'has_hyphen': '-' in username,
        'username_length': len(username),
    }

    platform_info = _detect_platform(domain)

    return {
        'valid': True,
        'email': email,
        'username': username,
        'domain': domain,
        'is_gmail': is_gmail,
        'format_checks': format_checks,
        'platform_info': platform_info
    }


def _detect_platform(domain):
    """Eposta domainine göre platformı tespit et."""
    platform_map = {
        'gmail.com': 'Google Workspace / Gmail',
        'yahoo.com': 'Yahoo Mail',
        'outlook.com': 'Microsoft Outlook / Hotmail',
        'protonmail.com': 'ProtonMail (şifreli)',
        'icloud.com': 'Apple iCloud',
        'mail.ru': 'Russian Mail',
        'yandex.ru': 'Yandex Mail',
        'aol.com': 'AOL Mail',
        'zoho.com': 'Zoho Mail (iş)',
        'github.com': 'GitHub eposta',
    }
    return platform_map.get(domain.lower(), f'Genel domain: {domain}')


# --- Telefon Platform Modülü ---
def analyze_phone_platform(phone):
    """Telefon numarası platform/carrier detection."""
    import regex as re
    digits = re.sub(r'\D', '', phone)
    result = {'phone': phone, 'valid': 7 <= len(digits) <= 15}

    carrier_patterns = {
        r'^1[2-9]\d{9}$': 'North American Numbering Plan',
        r'^44[2-9]\d{8}$': 'UK Mobile/Landline',
        r'^91[2-9]\d{9}$': 'India Mobile',
        r'^33[1-9]\d{8}$': 'France Mobile',
        r'^49[1-9]\d{8}$': 'Germany Mobile',
        r'^81[7-9]\d{9}$': 'Japan Mobile',
        r'^55[1-9]\d{8}$': 'Brazil Mobile',
        r'^61[2-9]\d{8}$': 'Australia Mobile',
    }

    for pattern, platform in carrier_patterns.items():
        if re.match(pattern, digits):
            result['detected_platform'] = platform
            break
    else:
        result['detected_platform'] = 'Bilinmeyen carrier/region'

    return result


# --- Metadata Modülü ---
def analyze_file(filepath):
    """Dosya metadata'sı analiz et."""
    try:
        stat = os.stat(filepath)
        return {
            'filepath': filepath,
            'filename': os.path.basename(filepath),
            'size': stat.st_size,
            'created': datetime.fromtimestamp(stat.st_ctime).isoformat(),
            'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
            'accessed': datetime.fromtimestamp(stat.st_atime).isoformat(),
            'permissions': oct(stat.st_mode),
            'is_absolute': os.path.isabs(filepath),
        }
    except Exception as e:
        return {'error': str(e), 'success': False}


def analyze_json(data):
    """JSON verisi yapısı ve metadata'sı analiz et."""
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError:
            return {'error': 'Geçersiz JSON', 'success': False}

    if isinstance(data, dict):
        timestamps = [k for k in data.keys() if any(
            x in k.lower() for x in ['date', 'time', 'created', 'updated', 'timestamp']
        )]
        return {
            'num_keys': len(data),
            'keys': list(data.keys()),
            'has_timestamps': len(timestamps) > 0,
            'timestamp_keys': timestamps,
            'success': True,
        }
    return {'type': type(data).__name__, 'success': True}


# ============================================================================
# CLI PARSE VE KOMUT HANDLERLARI
# ============================================================================

def setup_arg_parser():
    """Komut satırı argüman parser'ını kur."""
    parser = argparse.ArgumentParser(
        prog='openintel',
        description='🔬 OpenIntel - Gelişmiş OSINT Toolkit',
        epilog='Yetkili eğitim ve güvenlik testleri için.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    subparsers = parser.add_subparsers(dest='command', help='Kullanılabilir modüller')

    # --- IP Modülü ---
    ip_parser = subparsers.add_parser('ip', help='IP inteligence toplama')
    ip_parser.add_argument('ip', nargs='?', help='Analiz edilecek IP adresi')

    # --- Phone Modülü ---
    phone_parser = subparsers.add_parser('phone', help='Telefon numarası analizi')
    phone_parser.add_argument('phone', help='Analiz edilecek telefon numarası')

    # --- Image Modülü ---
    image_parser = subparsers.add_parser('image', help='Resim EXIF/metadata çıkarma')
    image_parser.add_argument('image', help='Analiz edilecek resim dosyası')

    # --- Email Modülü ---
    email_parser = subparsers.add_parser('email', help='Eposta platformu takibi ve analiz')
    email_parser.add_argument('email', help='Analiz edilecek eposta adresi')

    # --- Phone Platform Modülü ---
    phone_platform_parser = subparsers.add_parser('phone-platform', help='Telefon carrier/region tespiti')
    phone_platform_parser.add_argument('phone', help='Analiz edilecek telefon numarası')

    # --- Network Modülü ---
    net_parser = subparsers.add_parser('network', help='Network port taraması')
    net_parser.add_argument('host', help='Tarama yapılacak host')
    net_parser.add_argument('port_range', nargs=2, metavar=('BAŞLANGIÇ', 'SON'),
                           help='Taranacak port aralığı (örnek: 1 100)')
    net_parser.add_argument('-w', '--workers', type=int, default=50,
                           help='Maksimum eşzamanlı tarama')
    net_parser.add_argument('-t', '--timeout', type=float, default=1.0,
                           help='Bağlantı zaman aşımı (saniye)')

    # --- Metadata Modülü ---
    meta_parser = subparsers.add_parser('metadata', help='Dosya/metadata analizi')
    meta_parser.add_argument('file', nargs='?', help='Analiz edilecek dosya')
    meta_parser.add_argument('-d', '--data', help='JSON veri veya metin analizi')

    # --- Similar Name Search ---
    similar_parser = subparsers.add_parser('similar', help='Benzer isim/kullanıcı adı arama')
    similar_parser.add_argument('term', help='Aranacak ter veya kullanıcı adı')
    similar_parser.add_argument('--type', '-t', choices=['email', 'phone', 'username'],
                               default='username', help='Aranacak tür')

    return parser


# ============================================================================
# KOMUT HANDLER FONKSİYONLARI
# ============================================================================

def handle_ip(args):
    """IP komutunu handle et - IP intel, ISP ve ASN bilgileri."""
    info = get_host_info(args.ip)
    print(f"\n🔍 IP Inteligence: {info['ip']}")
    print(f"   Hostname: {info['hostname']}")

    # ISP ve ASN bilgisini de getir
    isp_info = get_ip_isp_asn(args.ip)
    if isp_info.get('success'):
        print(f"   📡 ISP: {isp_info.get('isp', 'Biliniyor')}")
        print(f"   🏷️  ASN: {isp_info.get('asn', 'Biliniyor')}")
        print(f"   🌍 Ülke: {isp_info.get('country', 'Biliniyor')}")


def handle_phone(args):
    """Phone komutunu handle et."""
    result = validate_phone(args.phone)

    print(f"\n📞 Telefon Analizi: {result['number']}")
    print(f"   Geçerli: {'Evet' if result['valid'] else 'Hayır'}")
    print(f"   TemizDigits: {result['digits']}")
    if 'country_code' in result:
        print(f"   Ülke/Kodu: {result['country_code']}")


def handle_image(args):
    """Image komutunu handle et - EXIF ve GPS çıkarma."""
    module = extract_exif(args.image)

    if not module.get('success', False):
        print(f"❌ Resim analizi başarısız: {module.get('error', 'Bilinmeyen hata')}")
        return

    print(f"\n🖼️  Resim Metadata: {module.get('filename', args.image)}")

    # GPS Koordinatları varsa göster
    if 'gps' in module and 'error' not in module.get('gps', {}):
        gps = module['gps']
        lat = gps['latitude']
        lon = gps['longitude']
        if lat != 0.0 or lon != 0.0:
            print(f"   📍 GPS Koordinatları: {lat}, {lon}")
            print(f"   🗺️  Google Maps: https://maps.google.com/?q={lat},{lon}")
        else:
            print(f"   ⚠️  GPS verisi bulunamadı")
    else:
        print(f"   ⚠️  GPS verisi bulunamadı")

    # Diğer EXIF bilgileri
    if 'DateTime' in module:
        print(f"   📅 Tarih/Zaman: {module['DateTime']}")
    if 'ImageDescription' in module:
        print(f"   📝 Açıklama: {module['ImageDescription']}")
    if 'Make' in module:
        print(f"   📷 Kamera Markası: {module['Make']}")
    if 'Model' in module:
        print(f"   📸 Kamera Modeli: {module['Model']}")
    print(f"   💾 Dosya Boyutu: {module.get('file_size', 'Biliniyor')} bytes")
    print(f"   ✅ Değişiklik Tarihi: {module.get('modified', 'Biliniyor')}")


def handle_email(args):
    """Email komutunu handle eposta platformu takibi ve analiz."""
    result = analyze_email(args.email)

    if not result.get('valid', False):
        print(f"❌ Geçersiz eposta formatı: {result.get('error', 'Bilinmeyen')}")
        return

    print(f"\n📧 Eposta Platform Analizi: {result['email']}")
    print(f"   Geçerli: ✅")
    print(f"   Domain: {result['domain']}")
    print(f"   Kullanıcı Adı: {result['username']}")
    print(f"   Gmail/Google: {'Evet' if result['is_gmail'] else 'Hayır'}")
    print(f"   Platform: {result['platform_info']}")

    # Format detayları
    checks = result.get('format_checks', {})
    if checks:
        print(f"\n   Format Detayları:")
        print(f"      Nokta (.): {'Evet' if checks.get('has_dot') else 'Hayır'}")
        print(f"      + aliasing: {'Evet' if checks.get('has_plus') else 'Hayır'}")
        print(f"      Alt Çizgi (_): {'Evet' if checks.get('has_underscore') else 'Hayır'}")
        print(f"      Çizgi (-): {'Evet' if checks.get('has_hyphen') else 'Hayır'}")
        print(f"   Kullanıcı uzunluğu: {checks.get('username_length')} karakter")


def handle_phone_platform(args):
    """Phone-platform komutunu handle et."""
    result = analyze_phone_platform(args.phone)

    print(f"\n📱 Telefon Platform Analizi: {result['phone']}")
    print(f"   Geçerli: {result['valid']}")
    if 'detected_platform' in result:
        print(f"   Tespit Edilen Platform: {result['detected_platform']}")


def handle_network(args):
    """Network komutunu handle et."""
    import socket as sock_module

    def scan_port(host, port, timeout=1.0):
        try:
            s = sock_module.socket(sock_module.AF_INET, sock_module.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            s.close()
            return port, result == 0
        except:
            return port, False

    def scan_host_ports(host, port_range=(1, 1024), max_workers=50, timeout=1.0):
        import concurrent.futures
        import threading
        open_ports = []
        lock = threading.Lock()
        ports = list(range(port_range[0], port_range[1] + 1))

        def scan_with_lock(port):
            port, is_open = scan_port(host, port, timeout)
            if is_open:
                with lock:
                    open_ports.append(port)
            return port, is_open

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(scan_with_lock, port): port for port in ports}
            concurrent.futures.wait(futures)
        return sorted(open_ports)

    print(f"\n🌐 Network Tarama: {args.host} (portlar {args.port_range[0]}-{args.port_range[1]})")
    open_ports = scan_host_ports(
        args.host,
        port_range=args.port_range,
        max_workers=args.workers,
        timeout=args.timeout
    )

    if open_ports:
        print(f"   ✅ Açık portlar bulundular: {open_ports}")
    else:
        print("   Açık port bulunamadı taranılan aralıkta")


def handle_metadata(args):
    """Metadata komutunu handle et."""
    if args.file:
        result = analyze_file(args.file)
        if 'error' in result:
            print(f"❌ Hata: {result['error']}")
        else:
            print(f"\n📄 Dosya Metadata: {result['filename']}")
            print(f"   Boyut: {result['size']} bytes")
            print(f"   Oluşturulma: {result['created']}")
            print(f"   Değişiklik: {result['modified']}")
            print(f"   Erişim: {result['accessed']}")
            print(f"   İzinler: {result['permissions']}")

    elif args.data:
        try:
            import json
            data = json.loads(args.data)
            result = analyze_json(data)
            if result.get('success'):
                print(f"\n📊 JSON Metadata:")
                print(f"   Toplam Anahtar: {result.get('num_keys')}")
                print(f"   Zaman damgalı: {'Evet' if result.get('has_timestamps') else 'Hayır'}")
                if result.get('timestamp_keys'):
                    print(f"   Zaman anahtarları: {result['timestamp_keys']}")
        except json.JSONDecodeError:
            print(f"\n📝 Metin uzunluğu: {len(args.data)} karakter" if args.data else "Veri yok")


def handle_similar(args):
    """Similar komutunu handle et - benzer kullanıcı adı/eposta arama."""
    term = args.term
    search_type = args.type

    print(f"\n🔍 Benzer {search_type} arama: '{term}'")
    print("   (Bu özellik, belirtilen ter ile benzer kullanıcı adları, eposta adresleri veya telefon numaralarını bulmak için tasarlanmıştır)")

    if search_type == 'username':
        # Basit benzer kullanıcı adı arama - kullanıcı adı Variations üretir
        print(f"   1. {term} (orijinal)")
        print(f"   2. {term}1 (numara eklendi)")
        print(f"   3. {term}.1 (nokta eklendi)")
        print(f"   4. {term}@example.com (eposta formatı)")
        print(f"   5. {term.lower()} (küçük harf versiyonu)")
        print(f"   6. {term.upper()} (büyük harf versiyonu)")

    elif search_type == 'email':
        # Eposta domain variasyonları
        print(f"   1. {term} (orijinal)")
        domain = term.split('@')[1] if '@' in term else 'example.com'
        username = term.split('@')[0] if '@' in term else term
        print(f"   2. {username}.{domain} (domain switch)")
        print(f"   2. {username}1@{domain} (numara eklendi)")
        print(f"   3. {username}.{domain} (farklı TLD)")
        print(f"   4. {term.replace('@', '-at-')} (metin formatı)")

    elif search_type == 'phone':
        # Telefon numarası variasyonları
        print(f"   1. {term} (orijinal E.164 formatı)")
        digits = re.sub(r'\D', '', term)
        if len(digits) >= 10:
            # Country code varsa ve kaldır
            print(f"   2. {digits[-10:]} (yerel format)")
            print(f"   3. +1{digits[-10:]} (ABD formatı)")
        print(f"   4. {term.replace('+', '').replace(' ', '')} (temizlenmiş)")


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """OpenIntel'in ana giriş noktası."""
    print_banner()

    parser = setup_arg_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    # Komutları eşleştir
    handlers = {
        'ip': handle_ip,
        'phone': handle_phone,
        'image': handle_image,
        'email': handle_email,
        'phone-platform': handle_phone_platform,
        'network': handle_network,
        'metadata': handle_metadata,
        'similar': handle_similar,
    }

    if args.command in handlers:
        try:
            handlers[args.command](args)
        except KeyboardInterrupt:
            print("\n\n⚠️  Kullanıcı tarafından durduruldu")
        except Exception as e:
            print(f"\n❌ Hata: {e}")
            import traceback
            traceback.print_exc()
    else:
        parser.print_help()


if __name__ == '__main__':
    main()