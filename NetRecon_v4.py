#!/usr/bin/env python3
import ipaddress, re, subprocess, time, shutil, os
from tempfile import TemporaryDirectory
from datetime import datetime
from pathlib import Path
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, LongTable, PageBreak
from reportlab.graphics.shapes import Drawing, Rect, String
from collections import Counter

NAVY=colors.HexColor('#183653'); PALE=colors.HexColor('#edf3f9')
HEAD=['Puerto','Protocolo','Estado','Servicio','Motivo','Producto','Versión','Información adicional']
styles=getSampleStyleSheet()
styles.add(ParagraphStyle(name='Cell',fontName='Helvetica',fontSize=7.5,leading=9,splitLongWords=True))
styles.add(ParagraphStyle(name='HeaderCell',parent=styles['Cell'],textColor=colors.white,fontName='Helvetica-Bold'))
def p(s, style='Normal'): return Paragraph(escape(str(s)),styles[style])
def table(rows,widths):
    data=[[p(v,'HeaderCell' if i==0 else 'Cell') for v in row] for i,row in enumerate(rows)]
    t=LongTable(data,colWidths=widths,repeatRows=1,hAlign='LEFT')
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('ROWBACKGROUNDS',(0,1),(-1,-1),[PALE,colors.white]),('VALIGN',(0,0),(-1,-1),'TOP'),('BOTTOMPADDING',(0,0),(-1,-1),3),('TOPPADDING',(0,0),(-1,-1),3),('LEFTPADDING',(0,0),(-1,-1),4),('RIGHTPADDING',(0,0),(-1,-1),4),('LINEBELOW',(0,0),(-1,0),1,NAVY)]))
    return t

def parse_xml(path):
    root=ET.parse(path).getroot(); host=root.find('host'); rows=[]
    if host is not None:
        for port in host.findall('./ports/port'):
            state=port.find('state'); service=port.find('service'); s=service.attrib if service is not None else {}
            if state is None or state.get('state')!='open': continue
            rows.append([port.get('portid',''),port.get('protocol',''),state.get('state',''),s.get('name','-'),state.get('reason','-'),s.get('product','-'),s.get('version','-'),s.get('extrainfo','-')])
    status=host.find('status') if host is not None else None
    finished=root.find('./runstats/finished')
    return rows,status.get('state','desconocido') if status is not None else 'no confirmado',finished.get('elapsed','-') if finished is not None else '-'

def recommendations(rows):
    groups = {}
    for port, proto, _, service, _, product, version, _ in rows:
        name = (service + ' ' + product).lower()
        if 'ajp' in name or port == '8009':
            priority, advice = 'Alta', 'AJP: restringir a servidores autorizados; deshabilitar si no se requiere y verificar parches y secreto del conector.'
        elif 'samba' in name or 'netbios' in name or 'microsoft-ds' in name or port in ('139','445'):
            priority, advice = 'Alta', 'SMB: restringir acceso por firewall, deshabilitar SMBv1 y auditar permisos y parches.'
        elif 'ssh' in name or port == '22':
            priority, advice = 'Media', 'SSH: exigir claves, restringir origen, deshabilitar acceso root y verificar actualizaciones.'
        elif 'http' in name or 'tomcat' in name or port in ('80','443','8080'):
            priority, advice = 'Media', 'Web: verificar parches de servidor y aplicaciones, exigir TLS y restringir consolas administrativas.'
        elif port in ('21','23','3306','5432') or any(x in name for x in ('telnet','mysql','postgres','ftp')):
            priority, advice = 'Alta', 'Restringir acceso a orígenes autorizados, exigir protocolos cifrados y revisar autenticación y parches.'
        else:
            priority, advice = 'Por evaluar', 'Validar necesidad operativa, exposición, configuración y actualizaciones del fabricante.'
        groups.setdefault((priority, advice), []).append(port + '/' + proto)
    order = {'Alta':0,'Media':1,'Por evaluar':2}
    return [(' / '.join(ports), priority, advice) for (priority,advice),ports in sorted(groups.items(),key=lambda x:order[x[0][0]])]

def conclusion(r):
    n=len(r['rows']); rec=recommendations(r['rows'])
    if r['note'] != 'Completado' or r['status'] != 'up':
        return 'La cobertura del análisis no está confirmada. Se recomienda validar conectividad y repetir la evaluación antes de emitir un juicio de seguridad.'
    if not n:
        return 'No se registraron puertos TCP abiertos en el alcance evaluado. Este resultado no acredita ausencia de vulnerabilidades; mantener controles y revisiones periódicas.'
    high=sum(len(ports.split(' / ')) for ports,priority,_ in rec if priority=='Alta')
    action = f'Se recomienda priorizar la revisión de {high} puertos con atención alta, ' if high else 'Se recomienda revisar los servicios expuestos, '
    return (f'El análisis registró {n} puertos TCP abiertos, que constituyen superficie de exposición del activo. '+action+'validar su necesidad operativa y contrastar versiones con avisos del fabricante. Asignar responsables de remediación y verificar los controles mediante una reevaluación. La criticidad definitiva requiere contexto del activo y validación de vulnerabilidades.')

def pdf_report(path,results,stamp,duration):
    styles['Title'].fontSize=17; styles['Title'].leading=20; styles['Title'].spaceAfter=3
    styles['Heading2'].fontSize=11; styles['Heading2'].leading=13; styles['Heading2'].spaceBefore=9; styles['Heading2'].spaceAfter=6
    styles['Normal'].fontSize=8; styles['Normal'].leading=10
    story=[p('NETRECON PRO v4.0','Title'),p('Informe técnico de reconocimiento y enumeración de red','Heading2'),p('Fecha: '+stamp),Spacer(1,6),p('01. Resumen ejecutivo','Heading2'),table([['Objetivos','Hosts activos confirmados','Puertos abiertos registrados','Duracion total (s)'],[len(results),sum(r['status']=='up' for r in results),sum(len(r['rows']) for r in results),round(duration,1)]],[130]*4),Spacer(1,6),p('Alcance: direcciones IPv4 autorizadas. Escaneo solicitado de 65 535 puertos TCP por objetivo; detección de servicios mediante Nmap. UDP no incluido.')]
    for r in results:
        story.extend([p('02. Identificación del host: '+r['ip'],'Heading2'),table([['Parametro','Resultado'],['Estado',r['status']],['TTL',r['ttl']],['Sistema operativo probable',r['os']],['Duracion Nmap (s)',r['elapsed']],['PING (s)',r['ping_time']],['Descubrimiento (s)',r['discovery_time']],['Enumeracion (s)',r['service_time']],['Perdida ICMP',r['loss']],['Latencia min/prom/max (ms)',r['latency']],['Resultado del proceso',r['note']]],[145,375]),Spacer(1,6),p('03. Inventario de puertos y servicios','Heading2')])
        if r['rows']: story.append(table([HEAD]+r['rows'],[37,48,37,55,44,78,84,137]))
        else: story.append(p('No se registraron puertos abiertos. Esto no demuestra ausencia de servicios.'))
        story.extend([Spacer(1,6),p('04. Distribución de servicios','Heading2')])
        counts=Counter(row[3] for row in r['rows'])
        for name,n in counts.most_common():
            d=Drawing(520,12); d.add(String(0,3,name[:45],fontSize=9)); d.add(Rect(135,2,340*n/max(counts.values()),8,fillColor=NAVY,strokeColor=None)); d.add(String(485,3,str(n),fontSize=9)); story.append(d)
        story.extend([p('05. Observaciones técnicas','Heading2'),p('La identificación del sistema operativo por TTL es referencial. Las versiones detectadas requieren contraste con el inventario y los parches instalados. La prioridad indicada es preventiva, no una severidad CVSS.')])
        rec = recommendations(r['rows'])
        if rec: story.extend([Spacer(1,5),table([['Puertos','Prioridad','Acción recomendada']]+[list(x) for x in rec],[83,65,372])])
        story.extend([p('06. Conclusión ejecutiva','Heading2'),p(conclusion(r))])
    def footer(c,doc):
        w,h=A4; c.setStrokeColor(NAVY); c.line(36,35,w-36,35); c.setFont('Helvetica',8); c.drawString(36,22,'NetRecon Pro v4.0 | Informe técnico'); c.drawRightString(w-36,22,f'Página {doc.page}')
    SimpleDocTemplate(str(path),pagesize=A4,leftMargin=36,rightMargin=36,topMargin=26,bottomMargin=40).build(story,onFirstPage=footer,onLaterPages=footer)

def html_report(path,results,stamp,duration):
    def e(v): return escape(str(v))
    def tab(headers,rows):
        return '<table><thead><tr>'+''.join('<th>'+e(x)+'</th>' for x in headers)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(x)+'</td>' for x in row)+'</tr>' for row in rows)+'</tbody></table>'
    parts=['<!doctype html><html lang="es"><meta charset="utf-8"><title>NetRecon Pro</title><style>body{font:15px Arial;color:#183653;margin:35px}header{background:#183653;color:white;padding:24px}table{border-collapse:collapse;width:100%;margin-bottom:24px}th,td{text-align:left;padding:10px;border:1px solid #d5dfe8;overflow-wrap:anywhere}th{background:#183653;color:white}tr:nth-child(odd){background:#edf3f9}h2{margin-top:28px}progress{width:60%;accent-color:#285780}</style><header><h1>NETRECON PRO v4.0</h1>Informe técnico de reconocimiento y enumeración de red</header>', '<p>Fecha: '+e(stamp)+'</p><h2>01. Resumen ejecutivo</h2>',tab(['Objetivos','Hosts activos confirmados','Puertos abiertos registrados','Duración (s)'],[[len(results),sum(r['status']=='up' for r in results),sum(len(r['rows']) for r in results),round(duration,1)]]),'<p>Escaneo solicitado de 65 535 puertos TCP por objetivo. UDP no incluido.</p>']
    for r in results:
        parts.extend(['<h2>02. Identificación del host: '+e(r['ip'])+'</h2>',tab(['Parámetro','Resultado'],[['Estado',r['status']],['TTL',r['ttl']],['Sistema operativo probable',r['os']],['Duración Nmap (s)',r['elapsed']],['PING (s)',r['ping_time']],['Descubrimiento (s)',r['discovery_time']],['Enumeración (s)',r['service_time']],['Pérdida ICMP',r['loss']],['Latencia min/prom/max (ms)',r['latency']],['Resultado del proceso',r['note']]]),'<h2>03. Inventario de puertos y servicios</h2>',tab(HEAD,r['rows']) if r['rows'] else '<p>No se registraron puertos abiertos.</p>','<h2>04. Distribución de servicios</h2>'])
        counts=Counter(row[3] for row in r['rows'])
        for name,n in counts.most_common(): parts.append(f'<p>{e(name)} <progress value="{n}" max="{max(counts.values())}"></progress> {n}</p>')
        parts.append('<h2>05. Observaciones técnicas</h2><p>El TTL es aproximado. Las versiones pueden ser incompletas. Un puerto abierto no demuestra una vulnerabilidad. Recomendaciones preventivas; contrastar versiones y parches con avisos del fabricante.</p>')
        rec = recommendations(r['rows'])
        if rec: parts.append(tab(['Puertos','Prioridad','Acción recomendada'],rec))
        parts.append('<h2>06. Conclusión ejecutiva</h2><p>'+e(conclusion(r))+'</p>')
    path.write_text(''.join(parts)+'</html>',encoding='utf-8')

def main():
    print('NETRECON PRO v4.0 | Network Discovery & Service Enumeration')
    try: ips=list(dict.fromkeys(str(ipaddress.IPv4Address(x)) for x in input('IPv4 autorizadas (separadas por espacios): ').split()))
    except ValueError: raise SystemExit('Direccion IPv4 invalida.')
    if not ips: raise SystemExit('No se ingresaron objetivos.')
    if input('Confirma permiso para analizar estas IP [s/N]: ').lower()!='s': return
    if not shutil.which('nmap'): raise SystemExit('Instala nmap primero.')
    if not shutil.which('ping'): raise SystemExit('Instala ping primero.')
    if os.geteuid() != 0: raise SystemExit('Ejecuta con privilegios elevados para el escaneo SYN.')
    stamp=datetime.now(); folder=Path('informes')/stamp.strftime('NetRecon_%Y%m%d_%H%M%S_%f'); folder.mkdir(parents=True)
    start=time.monotonic(); results=[]
    for ip in ips:
        print('\nAnalizando',ip,flush=True)
        t=time.monotonic()
        ping=subprocess.run(['ping','-c10',ip],capture_output=True,text=True,env={**os.environ,'LC_ALL':'C'})
        ping_time=round(time.monotonic()-t,2)
        m=re.search(r'ttl=(\d+)',ping.stdout,re.I); ttl=int(m.group(1)) if m else None
        loss_match=re.search(r'([\d.]+)% packet loss',ping.stdout)
        loss=loss_match.group(1)+'%' if loss_match else 'No disponible'
        latency_match=re.search(r'=\s*([\d.]+)/([\d.]+)/([\d.]+)/[\d.]+\s*ms',ping.stdout)
        latency='/'.join(latency_match.groups()) if latency_match else 'No disponible'
        osname='Linux / Unix / macOS posible' if ttl and ttl<=64 else 'Windows posible' if ttl and ttl<=128 else 'Equipo de red / Unix posible' if ttl else 'No determinado'
        with TemporaryDirectory() as temp:
            xml=Path(temp)/'discovery.xml'
            print('Fase 2: descubrimiento TCP',flush=True)
            t=time.monotonic()
            rc=subprocess.call(['nmap','-Pn','-p-',ip,'-T4','-v','-oX',str(xml)])
            discovery_time=round(time.monotonic()-t,2)
            service_time=0
            rows=[]; status='no confirmado'; note='Completado' if rc==0 else f'Error descubrimiento ({rc})'
            try: rows,status,_=parse_xml(xml)
            except (OSError,ET.ParseError): note+='; XML de descubrimiento no disponible o incompleto'
            ports=','.join(sorted({row[0] for row in rows if row[1]=='tcp'},key=int))
            if ports and note=='Completado':
                print('Fase 3: enumeracion de servicios',flush=True)
                xml2=Path(temp)/'services.xml'
                t=time.monotonic()
                rc2=subprocess.call(['nmap','-Pn','-sS','-sV','-p',ports,ip,'-T4','-v','-oX',str(xml2)])
                service_time=round(time.monotonic()-t,2)
                if rc2==0:
                    try:
                        detailed,_,_=parse_xml(xml2)
                        by_port={(r[0],r[1]):r for r in detailed}
                        if len(by_port)!=len(rows): note='Enumeracion parcial; revisar cambios de estado'
                        rows=[by_port.get((r[0],r[1]),r) for r in rows]
                    except (OSError,ET.ParseError): note='XML de enumeracion no disponible o incompleto'
                else: note=f'Error enumeracion ({rc2}); se conserva descubrimiento'
            elif not ports: print('Sin puertos abiertos registrados; se omite enumeracion.',flush=True)
            elapsed=round(discovery_time+service_time,2)
            # -Pn assumes the host is up; do not treat that assumption as confirmation.
            status='up' if ttl is not None or rows else 'no confirmado'
        results.append(dict(ip=ip,ttl=ttl if ttl else 'No disponible',os=osname,rows=rows,status=status,elapsed=elapsed,note=note,ping_time=ping_time,discovery_time=discovery_time,service_time=service_time,loss=loss,latency=latency))
    html_report(folder/'Informe_Web.html',results,stamp.strftime('%d/%m/%Y %H:%M:%S'),time.monotonic()-start)
    pdf_report(folder/'Informe_Tecnico.pdf',results,stamp.strftime('%d/%m/%Y %H:%M:%S'),time.monotonic()-start)
    print('Informes guardados en:',folder.resolve())
if __name__=='__main__': main()
