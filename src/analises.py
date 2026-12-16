"""Cálculos do painel: tráfego, latência, compras, segurança e incidentes."""
import numpy as np
import pandas as pd

JANELA = "5min"
EVENTOS_ATAQUE = ["request_blocked", "authentication_failed", "rate_limit_exceeded"]


def ler_eventos(caminho="dados/eventos.parquet"):
    return pd.read_parquet(caminho)


def servico_janela(df):
    """Métricas por serviço e janela de 5 minutos."""
    d = df.assign(janela=df.timestamp.dt.floor(JANELA), e5=df.status >= 500, e4=(df.status >= 400) & (df.status < 500))
    g = d.groupby(["service", "janela"], observed=True)
    out = g.agg(n=("status", "size"), e5=("e5", "sum"), e4=("e4", "sum"),
                p50=("duration_ms", "median"),
                p95=("duration_ms", lambda s: s.quantile(.95)),
                p99=("duration_ms", lambda s: s.quantile(.99))).reset_index()
    out["taxa5"] = out.e5 / out.n
    return out


def janelas_degradadas(sj):
    """Janela degradada: p95 > 3x a mediana do serviço (mín. +150 ms) ou 5xx > 10%."""
    base = sj.groupby("service", observed=True).p95.transform("median")
    sj = sj.copy()
    sj["degradada"] = ((sj.p95 > 3 * base) & (sj.p95 - base > 150)) | (sj.taxa5 > .10)
    return sj


def trafego(df):
    t = df.set_index("timestamp").resample("1min").size().rename("eventos").to_frame()
    t["base"] = t.eventos.rolling(60, center=True, min_periods=10).median()
    t["desvio"] = t.eventos / t.base - 1
    return t.reset_index()


def desfecho_pedidos(df):
    p = df[df.order_id.notna()]
    ev = p.groupby("order_id").event.agg(set)
    def f(s):
        if "purchase_completed" in s: return "Concluída"
        if "checkout_payment_failed" in s: return "Falha no pagamento"
        if "insufficient_stock" in s or "checkout_rejected" in s: return "Sem estoque"
        return "Sem desfecho"
    r = ev.map(f).rename("desfecho").reset_index()
    t0 = p.groupby("order_id").timestamp.min().rename("inicio").reset_index()
    return r.merge(t0, on="order_id")


def receita(df):
    c = df[df.event == "purchase_completed"].drop_duplicates("order_id")
    return c[["order_id", "timestamp", "order_value"]]


def ataques(df):
    a = df[df.event.isin(EVENTOS_ATAQUE)]
    g = a.groupby("client_ip").agg(
        pais=("country", lambda s: str(s.mode()[0])), agente=("user_agent", lambda s: s.mode()[0]),
        requisicoes=("event", "size"), bloqueios=("event", lambda s: (s == "request_blocked").sum()),
        falhas_login=("event", lambda s: (s == "authentication_failed").sum()),
        rate_limit=("event", lambda s: (s == "rate_limit_exceeded").sum()),
        usuarios=("user_id", "nunique")).reset_index()
    ruido = g.requisicoes.median() * 10
    g = g[g.requisicoes > max(ruido, 1000)].sort_values("requisicoes", ascending=False)
    def tipo(r):
        if "sqlmap" in r.agente: return "SQL injection / path traversal"
        if r.usuarios <= 1: return "Força bruta (1 usuário)"
        return "Password spraying"
    g["ataque"] = g.apply(tipo, axis=1)
    return g


def incidentes(sj, t, des):
    """Agrupa janelas degradadas consecutivas por serviço em incidentes."""
    ms = {"payment-gateway": ("Pagamento", "Gateway de pagamento lento / timeouts",
                              "Revisar timeouts, circuit breaker e provedor de pagamento."),
          "catalog-api": ("Banco do catálogo", "Perda de conexão com o banco do catálogo",
                          "Revisar pool de conexões e saúde do banco do catálogo.")}
    linhas = []
    for svc, (cat, tit, acao) in ms.items():
        s = sj[(sj.service == svc)].sort_values("janela")
        flag = s.degradada.values
        grp = (flag != np.roll(flag, 1)).cumsum()
        for _, blk in s.groupby(grp):
            if not blk.degradada.iloc[0]: continue
            ini, fim = blk.janela.min(), blk.janela.max() + pd.Timedelta(JANELA)
            perda = 0.0
            if svc == "payment-gateway":
                perda = ((des.inicio >= ini) & (des.inicio < fim) & (des.desfecho == "Falha no pagamento")).sum()
            linhas.append(dict(categoria=cat, titulo=tit, servico=svc, inicio=ini, fim=fim,
                               minutos=(fim - ini).total_seconds() / 60, p95_pico=blk.p95.max(),
                               err5_pico=blk.taxa5.max(), falhas_pagamento=int(perda), acao=acao))
    inc = pd.DataFrame(linhas).sort_values("inicio").reset_index(drop=True)
    return inc
