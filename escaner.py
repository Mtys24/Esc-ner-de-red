import pandas as pd
from scapy.all import ARP, Ether, srp, conf, get_if_addr, get_working_ifaces
import socket
import concurrent.futures
import os
from tqdm import tqdm

# Mantenemos los mínimos de UTF para el reporte final [cite: 2026-02-23]

def get_details_fast(ip):
    try:
        socket.setdefaulttimeout(0.3) 
        return socket.gethostbyaddr(ip)[0]
    except:
        return "-"

def get_best_interface():
    """Busca la interfaz que tiene una IP privada activa."""
    for iface in get_working_ifaces():
        ip = get_if_addr(iface)
        # Buscamos la que esté en el rango 192.168.X.X
        if ip.startswith("192.168."):
            return iface
    return conf.iface # Si no encuentra, usa la por defecto

def scan_segment(octet):
    prefix = f"192.168.{octet}"
    
    # FORZAMOS LA INTERFAZ CORRECTA
    target_iface = get_best_interface()
    print(f"\n[!] Escaneando segmento: {prefix}.0/24")
    print(f"[i] Usando interfaz: {target_iface.description} ({get_if_addr(target_iface)})")
    
    try:
        # Enviamos a través de la interfaz detectada
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=f"{prefix}.0/24"), 
                     timeout=8, 
                     retry=3, 
                     inter=0.02, 
                     iface=target_iface,
                     verbose=False)
        
        online_hosts = {rcv.psrc: rcv.hwsrc for _, rcv in ans}
        
        full_list = []
        for i in tqdm(range(1, 256), desc=f"Progreso Seg_{octet}", leave=True):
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
                    'IP': ip_str, 'Hostname': '-', 'MAC': '-', 'Estado': 'DISPONIBLE'
                })
        
        return (f"Segmento_{octet}", full_list)
    except Exception as e:
        print(f"Error en segmento {octet}: {e}")
        return None

def main():
    segmentos_objetivo = [2 , 3 , 4 , 5 , 6 , 7 ] # Aquí puedes poner [2, 3, 4, 7]
    final_results = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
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
        print(f"\n[OK] Archivo generado: {os.path.abspath(path)}")
        os.startfile(path)

if __name__ == "__main__":
    main()