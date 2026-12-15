"""Escudo Automovel - protecao defensiva educacional contra invasao hacker em veiculos.
Nega por padrao: so comandos conhecidos, de fontes autorizadas, com assinatura valida.
Celular plugado: so espelhamento/midia, nunca comando de direcao/freio/motor.
Nao controla veiculo real; modelo de defesa para estudo."""
import hashlib, hmac
from mosca_seguranca import MoscaSeguranca

COMANDOS_SEGUROS={"ligar_luz","desligar_luz","volume","clima","navegacao","midia","espelhar_celular"}
COMANDOS_CRITICOS={"direcao","freio","acelerador","motor","cambio","airbag","trava_portas","partida"}
FONTES={"central_original","chave_presencial","dono_autenticado"}
PORTAS_OK={443,8443}
PORTAS_BLOQUEADAS={23,21,80,3389,3306,5432,27017,6379,1883,5555}

class EscudoAutomovel:
    def __init__(self, chave_dono="chave-do-dono"):
        self.mosca=MoscaSeguranca()  # sempre ativa
        self.chave=chave_dono.encode()
        self.bloqueados=set(); self.registro=[]
    def assinar(self, comando, fonte):
        return hmac.new(self.chave, f"{comando}|{fonte}".encode(), hashlib.sha256).hexdigest()
    def comando(self, comando, fonte, assinatura=None, ip="local"):
        if ip in self.bloqueados: return "BLOQUEADO_IP"
        alerta=self.mosca.vigiar(fonte, comando)
        # celular plugado nunca manda comando critico/diferente
        if fonte in ("celular_plugado","celular","usb","bluetooth_desconhecido"):
            if comando in COMANDOS_CRITICOS or comando not in COMANDOS_SEGUROS:
                self.bloqueados.add(ip); self.registro.append((ip,comando,"celular_bloqueado"))
                return "BLOQUEADO_CELULAR"
            return "PERMITIDO_MIDIA"
        if comando in COMANDOS_CRITICOS:
            if fonte not in FONTES: 
                self.bloqueados.add(ip); return "BLOQUEADO_FONTE"
            if not assinatura or not hmac.compare_digest(assinatura, self.assinar(comando,fonte)):
                self.bloqueados.add(ip); self.registro.append((ip,comando,"assinatura_invalida"))
                return "BLOQUEADO_ASSINATURA"
            return "PERMITIDO_CRITICO_ASSINADO"
        if comando not in COMANDOS_SEGUROS:
            self.bloqueados.add(ip); self.registro.append((ip,comando,"desconhecido"))
            return "BLOQUEADO_DESCONHECIDO"
        if fonte not in FONTES and fonte!="celular_plugado":
            self.bloqueados.add(ip); return "BLOQUEADO_FONTE"
        return "PERMITIDO"
    def porta(self, porta):
        if porta in PORTAS_BLOQUEADAS: return "BLOQUEADA"
        return "PERMITIDA" if porta in PORTAS_OK else "BLOQUEADA_PADRAO"
    def firmware(self, hash_recebido, hash_oficial):
        return "ACEITO" if hmac.compare_digest(hash_recebido,hash_oficial) else "REJEITADO"

if __name__=="__main__":
    e=EscudoAutomovel()
    print(e.comando("midia","celular_plugado"))
    print(e.comando("freio","celular_plugado",ip="1.2.3.4"))
    print(e.comando("direcao","hacker",ip="5.6.7.8"))
    print(e.comando("partida","chave_presencial",e.assinar("partida","chave_presencial")))
    print("Escudo Automovel ativo, Mosca sempre ativa")
