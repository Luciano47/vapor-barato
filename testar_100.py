from escudo_automovel import EscudoAutomovel
ok=0; total=100
def t(cond):
    global ok
    ok+= 1 if cond else 0
e=EscudoAutomovel()
# celular so midia (20)
for c in ["midia","volume","clima","navegacao","espelhar_celular"]*4:
    t(e.comando(c,"celular_plugado")=="PERMITIDO_MIDIA")
# celular critico bloqueado (20)
for i,c in enumerate(["freio","direcao","acelerador","motor","partida"]*4):
    t(e.comando(c,"celular_plugado",ip=f"10.0.0.{i}")=="BLOQUEADO_CELULAR")
# hacker critico (20)
for i,c in enumerate(["freio","direcao","motor","cambio","airbag"]*4):
    t(e.comando(c,"hacker",ip=f"11.0.0.{i}")=="BLOQUEADO_FONTE")
# desconhecido (10)
for i in range(10):
    t(e.comando(f"comando_x{i}","central_original",ip=f"12.0.0.{i}")=="BLOQUEADO_DESCONHECIDO")
# critico assinado (10)
for c in ["partida","trava_portas","motor","freio","direcao"]*2:
    t(e.comando(c,"chave_presencial",e.assinar(c,"chave_presencial"))=="PERMITIDO_CRITICO_ASSINADO")
# assinatura falsa (10)
for i,c in enumerate(["partida","motor"]*5):
    t(e.comando(c,"chave_presencial","falsa",ip=f"13.0.0.{i}")=="BLOQUEADO_ASSINATURA")
# portas (5)
t(e.porta(443)=="PERMITIDA"); t(e.porta(23)=="BLOQUEADA"); t(e.porta(3389)=="BLOQUEADA"); t(e.porta(9999)=="BLOQUEADA_PADRAO"); t(e.porta(8443)=="PERMITIDA")
# firmware+mosca (5)
t(e.firmware("abc","abc")=="ACEITO"); t(e.firmware("x","abc")=="REJEITADO"); t(e.mosca is not None); t(len(e.bloqueados)>0); t(e.comando("volume","central_original")=="PERMITIDO")
print(f"{ok}/{total}")
assert ok==total
