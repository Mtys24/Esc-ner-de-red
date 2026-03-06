import pandas as pd
from scapy.all import ARP, Ether, srp
import socket
import concurrent.futures
import os
from tqdm import tqdm

# Mantenemos los mínimos de UTF para que el Excel no dé problemas con nombres raros
# de dispositivos o caracteres especiales.

def get_details_fast(ip):
    """Intenta obtener el nombre del equipo rápidamente."""
    try:
        socket.setdefaulttimeout(0.3) 
        return socket.gethostbyaddr(ip)[0]
    except:
        return "-"

def scan_segment(octet):
    prefix = f"192.168.{octet}"
    print(f"\n[!] Escaneando segmento: {prefix}.0/24")
    
    try:
        # Configuración de alta persistencia para igualar al Advanced IP Scanner
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=f"{prefix}.0/24"), 
                     timeout=10, retry=3, inter=0.01, verbose=False)
        
        online_hosts = {rcv.psrc: rcv.hwsrc for _, rcv in ans}
        
        full_list = []
        # Rango ajustado a 256 para incluir la IP .255 en el Excel
        for i in tqdm(range(1, 256), desc=f"Segmento {octet}", leave=True):
            ip_str = f"{prefix}.{i}"
            if ip_str in online_hosts:
                full_list.append({
                    'IP': ip_str,
                    'Hostname': get_details_fast(ip_str),
                    'MAC': online_hosts[ip_str],
                    'Estado': 'UTILIZADA'
                })
            else:
                full_list.append({
                    'IP': ip_str, 
                    'Hostname': '-', 
                    'MAC': '-', 
                    'Estado': 'DISPONIBLE'
                })
        
        return (f"Segmento_{octet}", full_list)
    except Exception as e:
        print(f"Error en segmento {octet}: {e}")
        return None

def main():
    segmentos_objetivo = [2, 3, 4]
    final_results = {}

    print("Iniciando escaneo de red (Rango completo 1-255)...")
    
    # Usamos 2 workers para no saturar el tráfico de respuesta en la tarjeta de red
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = {executor.submit(scan_segment, s): s for s in segmentos_objetivo}
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                name, data = res
                final_results[name] = data

    if final_results:
        path = 'Reporte_Red_Final.xlsx'
        with pd.ExcelWriter(path, engine='openpyxl') as writer:
            for sheet in sorted(final_results.keys()):
                pd.DataFrame(final_results[sheet]).to_excel(writer, sheet_name=sheet, index=False)
        
        print(f"\n[OK] Escaneo completado. Reporte en: {os.path.abspath(path)}")
        # Abre el Excel automáticamente al terminar
        os.startfile(path)

if __name__ == "__main__":
    main()

    ######