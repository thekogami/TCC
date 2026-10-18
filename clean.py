# -*- coding: utf-8 -*-
"""
clean.py (v2) - Detecção de ransomware em logs do Sysmon: LSTM-Autoencoder + Isolation Forest

Entrada: CSV gerado pelo EvtxECmd a partir de um .evtx do Sysmon (TimeCreated em UTC).
  Padrão: D:\\TCC\\piloto_evtxecmd.csv   (troque com --csv CAMINHO)

Uso (PowerShell, dentro de D:\\TCC):
  python clean.py --amostra               # mostra (com nomes de arquivo mascarados) como o CSV está
  python clean.py --preparar              # gera <csv>_slim.csv (pequeno, SEM nomes de arquivo)
  python clean.py --ataques               # detecta sozinho as execuções do ransomware (rótulo automático)
  python clean.py --janela "2026-10-12 00:06:00" "2026-10-12 00:08:00"   # eventos em volta de um horário
  python clean.py                         # treina, detecta e avalia (2 conjuntos de features)
  python clean.py --csv D:\\TCC\\coleta1_evtxecmd.csv                    # outro CSV

Rótulo do ataque (ground truth) - AUTOMÁTICO:
  ataque = criações de arquivo .enc (ID 11) + exclusões dos originais (ID 26) na pasta isca, agrupadas por
  proximidade no tempo. Cada grupo com >= MIN_ENC .enc E >= MIN_ENC exclusões é UMA execução do ransomware.
  Grupos de .enc SEM exclusões (ex.: copiar/mover os .enc pelo Explorer) NÃO são ataque: viram atividade normal.
  (para forçar janelas manuais, preencha ATAQUES_LOCAL.)

Treino / avaliação:
  - blocos NORMAIS = fora de qualquer ataque (+guarda de 30 s) e depois de TREINO_A_PARTIR_DE_LOCAL;
  - em ordem de tempo: 70% treino, 15% validação, 15% teste normal (falsos positivos);
  - o ataque nunca entra no treino (aprendizado não supervisionado: só vê comportamento normal);
  - todas as execuções do ataque são avaliadas.
  - dois conjuntos de features: "completo" (com raridade de processo e extensão) e "comportamento"
    (sem nomes de processo/extensão: só tipo de evento, ritmo e rajada). Se só o primeiro detecta, o modelo
    depende de ".enc"/"python.exe" serem novidade (vazamento); se os dois detectam, o resultado é mais forte.

Privacidade: o CSV do EvtxECmd tem nomes de arquivos pessoais. O arquivo *_slim.csv NÃO tem nomes de
arquivo (só horário, EventId, nome do processo, extensão e flags). Envie/publique apenas o slim.
"""
import argparse
import os
import random
import re
import sys

import numpy as np
import pandas as pd

# ============================ CONFIGURAÇÃO ============================
PASTA = r"D:\TCC"
CSV_ORIGINAL = os.path.join(PASTA, "piloto_evtxecmd.csv")   # pode ser trocado com --csv

LOCAL_PARA_UTC_HORAS = 3      # Brasília = UTC-3. O EvtxECmd grava TimeCreated em UTC.

# Rótulo automático do ataque (ver docstring)
PADRAO_ISCA = r"\\TCC\\test\\"        # caminho da pasta isca (regex): \TCC\test\
EXT_CRIPTO = ".enc"                      # extensão gerada pelo simulador
GAP_ATAQUE_S = 30                        # eventos do ataque separados por mais que isso = outra execução
MIN_ENC = 20                             # mínimo de arquivos .enc para considerar uma execução de ataque
EXIGE_EXCLUSAO = True                    # ransomware = cria .enc E EXCLUI os originais (ID 26) na pasta isca.
                                         # Cópia/mover .enc pelo Explorer (sem exclusões) NÃO é ataque.
MARGEM_S = 2                             # segundos somados ao fim de cada janela
GUARDA_S = 30                            # blocos até GUARDA_S s depois do ataque não contam como normais
# Janelas manuais (horário LOCAL). Se não estiver vazio, substitui o rótulo automático.
# Ex.: ATAQUES_LOCAL = [("2026-10-12 00:06:53", "2026-10-12 00:07:01")]
ATAQUES_LOCAL = []

# Se preenchido, o treino usa SÓ eventos a partir deste horário local (ex.: troca da configuração do Sysmon).
# Deixe None para usar tudo antes do primeiro ataque.
TREINO_A_PARTIR_DE_LOCAL = "2026-10-11 23:55:00"   # troca da config do Sysmon (eventos de arquivo passam a existir). None = usar tudo

TAMANHO_SEQ = 10              # eventos por bloco
PROP_TREINO = 0.70            # dos blocos NORMAIS (em ordem de tempo): 70% treino
PROP_VAL = 0.15               # próximos 15% validação; os 15% finais = teste normal (falsos positivos)
TOP_EVENT_IDS = 10            # EventIds mais comuns recebem coluna própria (one-hot)
PERCENTIL_LIMIAR = 99.0       # limiar = percentil dos scores de TREINO
PERSISTENCIA = 3              # blocos consecutivos acima do limiar para disparar o alerta
RAJADA_ID11_5S = 20           # >= este nº de criações (ID 11) em 5 s = "rajada" (normal ou não)
PESO_LSTM, PESO_IF = 0.5, 0.5
EPOCAS = 10
BATCH = 64
SEED = 42
N_SEMENTES = 5                # repete treino+avaliação com sementes diferentes e reporta média ± desvio
CONJUNTOS = ("completo", "comportamento")
# ======================================================================

# derivados do CSV escolhido (atualizados por definir_arquivos)
CSV_SLIM = SAIDA_BLOCOS = SAIDA_RESUMO = SAIDA_GRAFICO = TAG = None


def definir_arquivos(csv_path):
    global CSV_ORIGINAL, CSV_SLIM, SAIDA_BLOCOS, SAIDA_RESUMO, SAIDA_GRAFICO, TAG
    CSV_ORIGINAL = csv_path
    base = os.path.splitext(os.path.basename(csv_path))[0].replace("_evtxecmd", "")
    TAG = base
    CSV_SLIM = os.path.join(PASTA, f"{base}_slim.csv")
    SAIDA_BLOCOS = os.path.join(PASTA, f"resultado_{base}_blocos.csv")
    SAIDA_RESUMO = os.path.join(PASTA, f"resultado_{base}_resumo.csv")
    SAIDA_GRAFICO = os.path.join(PASTA, f"grafico_{base}")


definir_arquivos(CSV_ORIGINAL)

random.seed(SEED)
np.random.seed(SEED)


# ---------------------------- 1) LEITURA ------------------------------
CAMPOS_TEXTO = ["Payload", "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4",
                "PayloadData5", "PayloadData6", "ExecutableInfo", "MapDescription"]


def _extrair(blob, nome):
    """Procura o campo `nome` do Sysmon no texto do evento, em dois formatos possíveis:
       JSON ("@Name":"Image","#text":"...") ou texto simples (Image: ...)."""
    j = blob.str.extract(r'"@Name"\s*:\s*"' + nome + r'"\s*,\s*"#text"\s*:\s*"((?:[^"\\]|\\.)*)"')[0]
    t = blob.str.extract(r'(?<![A-Za-z])' + nome + r':\s*([^|\r\n"]+)')[0]
    return j.fillna(t).fillna("").str.replace("\\\\", "\\", regex=False).str.strip()


def ler_original(caminho):
    """Lê o CSV do EvtxECmd e devolve uma tabela enxuta (sem nomes de arquivo), em ordem cronológica."""
    df = None
    uso = lambda c: c in ["TimeCreated", "EventId"] + CAMPOS_TEXTO
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            df = pd.read_csv(caminho, encoding=enc, dtype=str, keep_default_na=False,
                             usecols=uso, low_memory=False)
            break
        except UnicodeDecodeError:
            continue
    if df is None:
        raise SystemExit("Não consegui ler o CSV (encoding).")
    print(f"CSV lido: {len(df)} eventos | colunas usadas: {list(df.columns)}")
    if "TimeCreated" not in df.columns or "EventId" not in df.columns:
        raise SystemExit("O CSV não tem TimeCreated/EventId. Ele foi gerado pelo EvtxECmd?")

    blob = pd.Series("", index=df.index)
    for c in CAMPOS_TEXTO:
        if c in df.columns:
            blob = blob + " | " + df[c]
    blob = blob.str.replace("\\\\", "\\", regex=False)         # normaliza \\ do JSON para \

    t = pd.to_datetime(df["TimeCreated"], errors="coerce", format="ISO8601")
    img = _extrair(blob, "Image")
    img = img.where(img != "", blob.str.extract(r'([A-Za-z]:\\[^"|]*?\.exe)')[0].fillna(""))
    img = img.str.replace("\\", "/", regex=False).str.split("/").str[-1].str.lower()
    alvo = _extrair(blob, "TargetFilename")
    ext = alvo.str.extract(r"(\.[^.\\/]+)$")[0].fillna("").str.lower()
    isca = blob.str.contains(PADRAO_ISCA, case=False, regex=True).astype(int) if PADRAO_ISCA else 0

    out = pd.DataFrame({"t_utc": t, "EventId": pd.to_numeric(df["EventId"], errors="coerce").fillna(-1).astype(int),
                        "image": img, "ext": ext, "isca": isca})
    ruins = out["t_utc"].isna().sum()
    if ruins:
        print(f"Aviso: {ruins} eventos sem horário foram descartados.")
    out = out.dropna(subset=["t_utc"]).reset_index(drop=True)
    if out["t_utc"].iloc[0] > out["t_utc"].iloc[-1]:
        print("Arquivo em ordem do mais novo para o mais antigo -> invertendo.")
        out = out.iloc[::-1].reset_index(drop=True)
    out = out.sort_values("t_utc", kind="mergesort").reset_index(drop=True)

    # cobertura da extração: se for baixa, o modelo perde as features de processo/extensão
    for eid, col in ((1, "image"), (11, "image"), (11, "ext"), (26, "ext")):
        m = out["EventId"] == eid
        if m.any():
            cob = (out.loc[m, col] != "").mean() * 100
            aviso = "" if cob >= 50 else "   <-- BAIXA: rode --amostra e me envie a saída"
            print(f"Cobertura '{col}' nos eventos ID {eid}: {cob:.0f}%{aviso}")
    return out


def _mascarar(txt):
    """Troca nomes de arquivo (algo.ext) por <arquivo>.ext e usuários em C:\\Users\\<x> por <usuario>."""
    txt = re.sub(r"(?i)(C:\\\\?Users\\\\?)[^\\\"|]+", r"\1<usuario>", txt)
    return re.sub(r"[^\\/\"|:]+(\.[A-Za-z0-9]{1,6})(?=[\"|\s:]|$)", r"<arquivo>\1", txt)


def amostra():
    """Mostra colunas preenchidas de 1 evento ID 1, 11 e 26 (nomes de arquivo MASCARADOS)."""
    df = pd.read_csv(CSV_ORIGINAL, dtype=str, keep_default_na=False, low_memory=False)
    print("Colunas do CSV:", list(df.columns))
    for eid in ("1", "11", "26"):
        d = df[df["EventId"] == eid]
        if len(d):
            r = d.iloc[len(d) // 2]
            print(f"\n--- 1 evento com EventId {eid} (nomes mascarados) ---")
            for c, v in r.items():
                if v:
                    print(f"{c}: {_mascarar(v)[:300]}")


def preparar():
    out = ler_original(CSV_ORIGINAL)
    out.to_csv(CSV_SLIM, index=False)
    print(f"\nArquivo enxuto salvo em: {CSV_SLIM}  ({os.path.getsize(CSV_SLIM) / 1e6:.1f} MB)")
    print("Ele só tem: horário, EventId, nome do processo, extensão e se cita a pasta isca. "
          "NÃO tem nomes de arquivo.")


def carregar():
    if os.path.exists(CSV_SLIM) and os.path.getmtime(CSV_SLIM) >= os.path.getmtime(CSV_ORIGINAL):
        s = pd.read_csv(CSV_SLIM, keep_default_na=False)
        s["t_utc"] = pd.to_datetime(s["t_utc"], format="ISO8601")
        s["image"] = s["image"].astype(str); s["ext"] = s["ext"].astype(str)
        return s
    s = ler_original(CSV_ORIGINAL)
    s.to_csv(CSV_SLIM, index=False)
    return s


def L(t):
    """UTC -> horário local (Timestamp ou Series)."""
    return t - pd.Timedelta(hours=LOCAL_PARA_UTC_HORAS)


# ------------------------ 2) RÓTULO DO ATAQUE -------------------------
def grupos_candidatos(s):
    """Grupos de eventos .enc / exclusões (ID 26) na pasta isca, separados por pausas > GAP_ATAQUE_S."""
    enc = (s["EventId"] == 11) & (s["ext"] == EXT_CRIPTO)
    exc = (s["EventId"] == 26) & (s["isca"] == 1)
    ev = s[enc | exc]
    if ev.empty:
        return []
    t = ev["t_utc"]
    grupo = (t.diff().dt.total_seconds() > GAP_ATAQUE_S).fillna(False).cumsum()
    out = []
    for _, idx in t.groupby(grupo).groups.items():
        g = s.loc[idx]
        n_enc = int(((g["EventId"] == 11) & (g["ext"] == EXT_CRIPTO)).sum())
        n_del = int((g["EventId"] == 26).sum())
        procs = sorted(set(g["image"][g["image"] != ""]))
        out.append(dict(ini=g["t_utc"].iloc[0], fim=g["t_utc"].iloc[-1] + pd.Timedelta(seconds=MARGEM_S),
                        n_enc=n_enc, n_del=n_del, procs=procs))
    return [c for c in out if c["n_enc"] >= MIN_ENC]


def _eh_ataque(c):
    return (c["n_del"] >= MIN_ENC) if EXIGE_EXCLUSAO else True


def obter_ataques(s):
    """Lista de janelas (inicio_utc, fim_utc), uma por execução do ransomware."""
    if ATAQUES_LOCAL:
        return [(pd.Timestamp(a) + pd.Timedelta(hours=LOCAL_PARA_UTC_HORAS),
                 pd.Timestamp(b) + pd.Timedelta(hours=LOCAL_PARA_UTC_HORAS)) for a, b in ATAQUES_LOCAL]
    return [(c["ini"], c["fim"]) for c in grupos_candidatos(s) if _eh_ataque(c)]


def mostrar_ataques():
    s = carregar()
    print(f"\nPeríodo (local): {L(s['t_utc'].iloc[0])} -> {L(s['t_utc'].iloc[-1])} | eventos: {len(s)}")
    print("EventIds no log:", s["EventId"].value_counts().to_dict())
    aj = obter_ataques(s)
    if not aj:
        print(f"\nNenhuma execução do ataque encontrada (>= {MIN_ENC} criações '{EXT_CRIPTO}' na pasta isca).")
        print("Rode --amostra para conferir se os eventos 11 e 26 trazem o nome do arquivo.")
        return
    desc = [c for c in grupos_candidatos(s) if not _eh_ataque(c)] if not ATAQUES_LOCAL else []
    if desc:
        print(f"\n{len(desc)} grupo(s) de arquivos {EXT_CRIPTO} DESCARTADO(S) como ataque (criação sem exclusão dos originais "
              "= cópia/movimentação normal; entram como atividade NORMAL difícil):")
        for c in desc:
            print(f"  {L(c['ini']):%Y-%m-%d %H:%M:%S} -> {L(c['fim']):%H:%M:%S} | {EXT_CRIPTO} criados={c['n_enc']} | "
                  f"exclusões(26)={c['n_del']} | processos={c['procs'][:3]}")
    print(f"\n{len(aj)} execução(ões) do ransomware detectada(s):")
    for k, (a, b) in enumerate(aj, 1):
        m = (s["t_utc"] >= a) & (s["t_utc"] <= b)
        d = s[m]
        print(f"  #{k}: {L(a):%Y-%m-%d %H:%M:%S} -> {L(b):%H:%M:%S}  ({(b - a).total_seconds():.0f} s) | "
              f"eventos={len(d)} | {EXT_CRIPTO} criados={int(((d.EventId == 11) & (d.ext == EXT_CRIPTO)).sum())} | "
              f"exclusões(26)={int((d.EventId == 26).sum())} | processos={sorted(set(d.image[d.image != '']))[:4]}")
    # rajadas normais de criação de arquivos (testes difíceis)
    t = s["t_utc"].values.astype("int64")
    is11 = (s["EventId"].values == 11).astype(int)
    cum = np.concatenate([[0], np.cumsum(is11)])
    ini = np.searchsorted(t, t - 5_000_000_000, side="left")
    cnt = cum[np.arange(len(t)) + 1] - cum[ini]
    fora = np.ones(len(s), bool)
    for a, b in aj:
        fora &= ~((s["t_utc"] >= a - pd.Timedelta(seconds=GUARDA_S)) & (s["t_utc"] <= b + pd.Timedelta(seconds=GUARDA_S))).values
    rj = (cnt >= RAJADA_ID11_5S) & fora
    print(f"\nEventos em rajadas NORMAIS de criação de arquivos (>= {RAJADA_ID11_5S} criações em 5 s, fora do ataque): {int(rj.sum())}")
    if rj.any():
        tt = L(s.loc[rj, "t_utc"])
        print(f"  de {tt.iloc[0]:%Y-%m-%d %H:%M:%S} até {tt.iloc[-1]:%Y-%m-%d %H:%M:%S}  | processos: "
              f"{s.loc[rj, 'image'].value_counts().head(3).to_dict()}")


def janela(inicio_local, fim_local):
    """Mostra o que o Sysmon registrou em um intervalo (horário local)."""
    s = carregar()
    loc = L(s["t_utc"])
    ini, fim = pd.Timestamp(inicio_local), pd.Timestamp(fim_local)
    m = (loc >= ini) & (loc <= fim)
    d = s[m].copy(); d["local"] = loc[m]
    print(f"\nJanela {ini} -> {fim} (horário local): {len(d)} eventos")
    if len(d) == 0:
        return
    curta = (fim - ini) <= pd.Timedelta(minutes=10)
    print("\nEventos por " + ("segundo:" if curta else "minuto:"))
    print(d["local"].dt.floor("s" if curta else "min").value_counts().sort_index().to_string())
    print("\nCombinações EventId + processo mais frequentes:")
    print(d.groupby(["EventId", "image"]).size().sort_values(ascending=False).head(15).to_string())
    print("\nProcessos que aparecem nesta janela e NÃO aparecem antes dela:")
    antes = set(s.loc[loc < ini, "image"])
    novos = d.loc[~d["image"].isin(antes) & (d["image"] != ""), "image"].value_counts().head(15)
    print(novos.to_string() if len(novos) else "(nenhum)")
    saida = os.path.join(PASTA, f"janela_{TAG}.csv")
    d[["local", "EventId", "image", "ext", "isca"]].to_csv(saida, index=False)
    print(f"\nLista completa dos eventos da janela salva em: {saida}  (sem nomes de arquivo)")


# ---------------------------- 3) FEATURES -----------------------------
def _contagem_janela(t_ns, ate_ns, peso=None):
    """Nº (ou soma de peso) de eventos nos `ate_ns` ns anteriores, incluindo o próprio evento."""
    ini = np.searchsorted(t_ns, t_ns - ate_ns, side="left")
    cum = np.concatenate([[0], np.cumsum(peso if peso is not None else np.ones(len(t_ns)))])
    return cum[np.arange(len(t_ns)) + 1] - cum[ini]


def construir_features(s, mask_tr, conjunto):
    """Features por evento. Estatísticas (top IDs, raridade, escala) vêm SÓ dos eventos de treino (mask_tr)."""
    tr = s[mask_tr]
    top = list(tr["EventId"].value_counts().head(TOP_EVENT_IDS).index)
    cols = {}
    for e in top:
        cols[f"id_{e}"] = (s["EventId"] == e).astype(float)
    cols["id_outro"] = (~s["EventId"].isin(top)).astype(float)

    dt_ms = s["t_utc"].diff().dt.total_seconds().fillna(0).clip(lower=0) * 1000.0
    cols["dt_log"] = np.log1p(dt_ms)                                   # rajadas = intervalos curtos
    t_ns = s["t_utc"].values.astype("int64")
    cols["taxa_1s"] = np.log1p(_contagem_janela(t_ns, 1_000_000_000))  # eventos no último segundo

    if conjunto == "completo":
        def raridade(coluna):
            cont = tr[coluna].value_counts()
            n = len(tr) + 1.0
            r = -np.log((s[coluna].map(cont).fillna(0) + 1.0) / n)       # nunca visto = raridade máxima
            r[s[coluna] == ""] = 0.0
            return r
        cols["raridade_processo"] = raridade("image")
        cols["raridade_extensao"] = raridade("ext")

    F = pd.DataFrame(cols)
    mn, mx = F[mask_tr].min(), F[mask_tr].max()
    F = ((F - mn) / (mx - mn).replace(0, 1.0)).clip(lower=-1, upper=10)   # escala 0-1 ajustada no treino
    return F.values.astype("float32"), list(F.columns)


def criar_janelas(X, n):
    idx = np.arange(len(X) - n + 1)[:, None] + np.arange(n)[None, :]
    return X[idx]


# ------------------------------ 4) MODELO ------------------------------
def construir_lstm_ae(n, f):
    from tensorflow.keras import Sequential
    from tensorflow.keras.layers import Input, LSTM, RepeatVector, TimeDistributed, Dense
    m = Sequential([Input(shape=(n, f)),
                    LSTM(32, return_sequences=False),
                    RepeatVector(n),
                    LSTM(32, return_sequences=True),
                    TimeDistributed(Dense(f))])
    m.compile(optimizer="adam", loss="mse")
    return m


def zscore(x, ref):
    return (x - ref.mean()) / (ref.std() + 1e-12)


def persistente(alerta, k):
    s = pd.Series(alerta.astype(int))
    return s.rolling(k, min_periods=k).min().fillna(0).values == 1


def avaliar(nome, H, thr, t_fim, eh_ataque, eh_val, eh_pos, eh_raj, ataques):  # eh_pos = teste normal
    from sklearn.metrics import roc_auc_score
    alerta = persistente(H > thr, PERSISTENCIA)
    normal = eh_val | eh_pos
    tp = int((alerta & eh_ataque).sum()); fp = int((alerta & normal).sum())
    fn = int((~alerta & eh_ataque).sum())
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    f1 = 2 * prec * rec / (prec + rec) if prec == prec and rec == rec and prec + rec > 0 else float("nan")
    av = eh_ataque | normal
    auc = roc_auc_score(eh_ataque[av], H[av]) if eh_ataque.any() and normal.any() else float("nan")
    lats, det = [], 0
    for a, b in ataques:
        dentro = (t_fim >= a) & (t_fim <= b)
        idx = np.where(alerta & dentro)[0]
        if len(idx):
            det += 1; lats.append((t_fim[idx[0]] - a).total_seconds())
    rj = eh_raj & normal
    return dict(modo=nome, limiar=thr, AUC=auc,
                FP_validacao_pct=(alerta[eh_val].mean() * 100) if eh_val.any() else float("nan"),
                FP_teste_normal_pct=(alerta[eh_pos].mean() * 100) if eh_pos.any() else float("nan"),
                FP_rajada_normal_pct=(alerta[rj].mean() * 100) if rj.any() else float("nan"),
                ataques_detectados=det, n_ataques=len(ataques),
                recall_blocos=rec, precisao=prec, F1=f1,
                latencia_media_s=float(np.mean(lats)) if lats else float("nan")), alerta


def executar():
    import tensorflow as tf
    from sklearn.ensemble import IsolationForest
    tf.random.set_seed(SEED)

    s = carregar()
    ataques = obter_ataques(s)
    if not ataques:
        raise SystemExit(f"Nenhuma execução do ataque encontrada (>= {MIN_ENC} criações '{EXT_CRIPTO}' + exclusões na "
                         "pasta isca). Rode: python clean.py --ataques")
    ataques = [(a, min(b, s["t_utc"].iloc[-1])) for a, b in ataques]
    print("Execuções do ataque (horário local): " +
          " | ".join(f"{L(a):%d/%m %H:%M:%S}->{L(b):%H:%M:%S}" for a, b in ataques))

    n = TAMANHO_SEQ
    t_ev = s["t_utc"].values
    t_fim = pd.to_datetime(t_ev[n - 1:])                      # horário do último evento de cada bloco
    t_ini = pd.to_datetime(t_ev[:len(t_fim)])                 # horário do primeiro evento de cada bloco
    eh_ataque = np.zeros(len(t_fim), bool); guarda = np.zeros(len(t_fim), bool)
    ev_ataque = np.zeros(len(s), bool); ev_guarda = np.zeros(len(s), bool)
    g = pd.Timedelta(seconds=GUARDA_S)
    for a, b in ataques:
        eh_ataque |= np.asarray((t_fim >= a) & (t_fim <= b))
        guarda |= np.asarray((t_fim >= a - g) & (t_ini <= b + g))           # bloco toca o ataque (+guarda)
        ev_guarda |= np.asarray((s["t_utc"] >= a - g) & (s["t_utc"] <= b + g))
    # blocos NORMAIS: fora de qualquer ataque (+guarda) e, se definido, após a troca da config do Sysmon
    normal = ~guarda
    if TREINO_A_PARTIR_DE_LOCAL:
        corte_ini = pd.Timestamp(TREINO_A_PARTIR_DE_LOCAL) + pd.Timedelta(hours=LOCAL_PARA_UTC_HORAS)
        normal &= np.asarray(t_ini >= corte_ini)
    idx = np.where(normal)[0]
    if len(idx) < 500:
        raise SystemExit(f"Só {len(idx)} blocos normais: linha de base pequena demais. Colete mais dias de uso normal.")
    k1 = int(len(idx) * PROP_TREINO); k2 = int(len(idx) * (PROP_TREINO + PROP_VAL))
    i_tr, i_val, i_te = idx[:k1], idx[k1 + n:k2], idx[k2 + n:]    # folga de n blocos entre os conjuntos
    eh_val = np.zeros(len(t_fim), bool); eh_val[i_val] = True
    eh_te = np.zeros(len(t_fim), bool); eh_te[i_te] = True
    # rajadas normais de criação de arquivo (teste difícil)
    t_ns = s["t_utc"].values.astype("int64")
    cnt11 = _contagem_janela(t_ns, 5_000_000_000, (s["EventId"].values == 11).astype(float))
    eh_raj = (cnt11 >= RAJADA_ID11_5S)[n - 1:]
    # eventos usados para as estatísticas do treino (top IDs, raridade, escala): só os dos blocos de treino
    mask_tr = np.zeros(len(s), bool)
    for i in i_tr:
        mask_tr[i:i + n] = True
    mask_tr &= ~ev_guarda
    print(f"Eventos: {len(s)} | blocos: {len(t_fim)} | normais={len(idx)} -> treino={len(i_tr)} | validação={len(i_val)} "
          f"| teste normal={len(i_te)} | ataque={eh_ataque.sum()} | descartados (guarda)={int(guarda.sum() - eh_ataque.sum())}")
    print(f"Treino: {L(t_ini[i_tr[0]]):%d/%m %H:%M} -> {L(t_fim[i_tr[-1]]):%d/%m %H:%M} | "
          f"teste normal: {L(t_ini[i_te[0]]):%d/%m %H:%M} -> {L(t_fim[i_te[-1]]):%d/%m %H:%M}")
    print(f"Blocos de rajada normal de criação de arquivos no teste/validação: {(eh_raj & (eh_val | eh_te)).sum()}")
    ids_ataque = set(s.loc[np.logical_or.reduce([((s["t_utc"] >= a) & (s["t_utc"] <= b)).values for a, b in ataques]), "EventId"])
    faltam = sorted(ids_ataque - set(s.loc[mask_tr, "EventId"]))
    if faltam:
        print(f"\n*** AVISO: EventIds presentes no ataque e AUSENTES do treino: {faltam}. "
              "A detecção tende a ser trivial (tipo de evento novo). Colete mais linha de base com a MESMA "
              "configuração do Sysmon do ataque. ***\n")

    todas, saidas_df = [], {}
    for conjunto in CONJUNTOS:
        print(f"\n================ Conjunto de features: {conjunto} ================")
        X, nomes = construir_features(s, mask_tr, conjunto)
        print("Features por evento:", nomes)
        W = criar_janelas(X, n)
        f = W.shape[2]
        flat = W.reshape(len(W), -1)
        for k in range(N_SEMENTES):
            seed = SEED + k
            print(f"\n--- {conjunto} | semente {seed} ({k + 1}/{N_SEMENTES}) ---")
            random.seed(seed); np.random.seed(seed)
            tf.keras.backend.clear_session(); tf.random.set_seed(seed)
            ae = construir_lstm_ae(n, f)
            h = ae.fit(W[i_tr], W[i_tr], epochs=EPOCAS, batch_size=BATCH, verbose=0,
                       validation_data=(W[i_val], W[i_val]))
            l0, l1 = h.history["loss"][0], h.history["loss"][-1]
            print(f"LSTM-AE: loss treino {l0:.6f} -> {l1:.6f} ({(l0 - l1) / l0 * 100:.1f}% de redução) "
                  f"| val_loss final {h.history['val_loss'][-1]:.6f}")
            E = np.mean((W - ae.predict(W, batch_size=256, verbose=0)) ** 2, axis=(1, 2))
            iso = IsolationForest(n_estimators=100, random_state=seed).fit(flat[i_tr])
            S = -iso.score_samples(flat)

            zE, zS = zscore(E, E[i_tr]), zscore(S, S[i_tr])
            modos = {"LSTM-AE": zE, "IsolationForest": zS,
                     f"Hibrido({PESO_LSTM:.2f}/{PESO_IF:.2f})": PESO_LSTM * zE + PESO_IF * zS}
            saida = pd.DataFrame({"t_utc": t_fim, "E_lstm": E, "S_if": S, "ataque": eh_ataque,
                                  "treino": np.isin(np.arange(len(t_fim)), i_tr),
                                  "validacao": eh_val, "teste_normal": eh_te, "rajada_normal": eh_raj})
            limiares = {}
            for nome, H in modos.items():
                thr = np.percentile(H[i_tr], PERCENTIL_LIMIAR)
                r, alerta = avaliar(nome, H, thr, t_fim, eh_ataque, eh_val, eh_te, eh_raj, ataques)
                r["conjunto"] = conjunto; r["semente"] = seed; todas.append(r); limiares[nome] = thr
                saida["H_" + nome] = H; saida["alerta_" + nome] = alerta
            if k == 0:
                cl, ci = np.abs(PESO_LSTM * zE), np.abs(PESO_IF * zS)
                print("Contribuição no híbrido (|peso*z|, mediana):  "
                      f"normais LSTM={np.median(cl[eh_val]):.3f} IF={np.median(ci[eh_val]):.3f}  |  "
                      f"ataque LSTM={np.median(cl[eh_ataque]):.3f} IF={np.median(ci[eh_ataque]):.3f}")
                saidas_df[conjunto] = (saida, list(modos)[-1], limiares[list(modos)[-1]])

    tab = pd.DataFrame(todas)
    pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
    num = ["AUC", "FP_validacao_pct", "FP_teste_normal_pct", "FP_rajada_normal_pct", "ataques_detectados",
           "recall_blocos", "precisao", "F1", "latencia_media_s"]
    agr = tab.groupby(["conjunto", "modo"], sort=False)[num].agg(["mean", "std"])
    agr.columns = [f"{a}_{b}" for a, b in agr.columns]
    agr = agr.reset_index()
    resumo = pd.DataFrame({"conjunto": agr["conjunto"], "modo": agr["modo"]})
    for c in num:
        resumo[c] = agr[f"{c}_mean"].round(3).astype(str) + " ± " + agr[f"{c}_std"].fillna(0).round(3).astype(str)
    print(f"\n================ RESULTADOS (média ± desvio em {N_SEMENTES} sementes; "
          f"{len(ataques)} execuções do ataque avaliadas) ================")
    print(resumo.to_string(index=False))
    tab.to_csv(SAIDA_RESUMO.replace("_resumo", "_por_semente"), index=False)
    resumo.to_csv(SAIDA_RESUMO, index=False)
    for conj, (saida, nome_h, thr) in saidas_df.items():
        saida.to_csv(SAIDA_BLOCOS.replace("_blocos", f"_blocos_{conj}"), index=False)
        grafico(saida, nome_h, thr, ataques, conj)
    print(f"\nSalvo: {SAIDA_RESUMO} e *_por_semente.csv (+ blocos e gráficos por conjunto em {PASTA})")


def grafico(saida, nome, thr, ataques, conjunto):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib não instalado; gráfico não gerado (pip install matplotlib).")
        return
    sel = ataques[:6]
    ncol = min(len(sel), 3); nlin = int(np.ceil(len(sel) / ncol))
    fig, axs = plt.subplots(nlin, ncol, figsize=(4.6 * ncol, 3.2 * nlin), squeeze=False)
    for k, (a, b) in enumerate(sel):
        ax = axs[k // ncol][k % ncol]
        j = (saida["t_utc"] >= a - pd.Timedelta(minutes=3)) & (saida["t_utc"] <= b + pd.Timedelta(minutes=2))
        d = saida[j]
        ax.plot(L(d["t_utc"]), d["H_" + nome], lw=0.7, color="#1f4e79", label="Score H")
        ax.axhline(thr, color="#c0392b", ls="--", lw=1, label="Limiar")
        ax.axvspan(L(a), L(b), color="#f5b7b1", alpha=0.6, label="Ataque")
        ax.set_title(f"Ataque {k + 1} - {L(a):%d/%m %H:%M:%S}", fontsize=9)
        ax.tick_params(labelsize=7)
        ax.xaxis.set_major_formatter(matplotlib.dates.DateFormatter("%H:%M"))
        if k == 0:
            ax.legend(fontsize=7, loc="upper left")
    for k in range(len(sel), nlin * ncol):
        axs[k // ncol][k % ncol].axis("off")
    fig.suptitle(f"Features: {conjunto}", fontsize=10)
    fig.tight_layout()
    arq = f"{SAIDA_GRAFICO}_{conjunto}.png"
    fig.savefig(arq, dpi=200); plt.close(fig)
    print(f"Salvo: {arq}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="CSV do EvtxECmd (padrão: " + CSV_ORIGINAL + ")")
    ap.add_argument("--sementes", type=int, help="nº de repetições com sementes diferentes (padrão: %d)" % N_SEMENTES)
    ap.add_argument("--amostra", action="store_true")
    ap.add_argument("--preparar", action="store_true")
    ap.add_argument("--ataques", action="store_true")
    ap.add_argument("--janela", nargs=2, metavar=("INICIO", "FIM"),
                    help='ex.: --janela "2026-10-12 00:06:00" "2026-10-12 00:08:00" (horário local)')
    a = ap.parse_args()
    if a.csv:
        definir_arquivos(a.csv)
    if a.sementes:
        N_SEMENTES = a.sementes
    if a.amostra:
        amostra()
    elif a.preparar:
        preparar()
    elif a.ataques:
        mostrar_ataques()
    elif a.janela:
        janela(*a.janela)
    else:
        executar()