"""Painel Streamlit: análise de incidentes em logs de e-commerce (LogLab)."""
import os, sys
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))
import analises as A

CAMINHO = "dados/eventos.parquet"
AZUL, LARANJA, VERDE, VERMELHO = "#257de0", "#f47230", "#00b894", "#dc3c3d"
CAT_COR = {"Pagamento": AZUL, "Banco do catálogo": LARANJA, "Segurança": VERDE}

st.set_page_config(page_title="Análise de Incidentes", layout="wide")


def tema():
    escuro = getattr(st.context.theme, "type", "light") == "dark"
    return dict(escuro=escuro, texto="#fafafa" if escuro else "#191919",
                grade="#2a2e37" if escuro else "#e7e7e7", fundo="#0e1117" if escuro else "#ffffff")


def estilo(fig, altura=380):
    t = tema()
    fig.update_layout(height=altura, paper_bgcolor=t["fundo"], plot_bgcolor=t["fundo"],
                      font_color=t["texto"], margin=dict(l=10, r=10, t=40, b=10),
                      legend=dict(orientation="h", y=1.1))
    fig.update_xaxes(gridcolor=t["grade"]); fig.update_yaxes(gridcolor=t["grade"])
    return fig


def brl(v):
    return f"R$ {v:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


@st.cache_resource
def preparar(mtime):
    df = A.ler_eventos(CAMINHO)
    sj = A.janelas_degradadas(A.servico_janela(df))
    des = A.desfecho_pedidos(df)
    rec = A.receita(df)
    t = A.trafego(df)
    atq = A.ataques(df)
    inc = A.incidentes(sj, t, des)
    ticket = rec.order_value.mean()
    inc["perda_estimada"] = inc.falhas_pagamento * ticket
    # incidente de segurança (um por IP atacante)
    base = df[df.client_ip.isin(atq.client_ip)]
    seg = base.groupby("client_ip").timestamp.agg(["min", "max"]).reset_index()
    seg = seg.merge(atq[["client_ip", "ataque", "requisicoes", "pais"]], on="client_ip")
    seg = pd.DataFrame(dict(categoria="Segurança", titulo="Ataque de " + seg.ataque, servico="waf-edge",
                            inicio=seg["min"], fim=seg["max"], minutos=(seg["max"] - seg["min"]).dt.total_seconds() / 60,
                            p95_pico=0, err5_pico=0, falhas_pagamento=0, acao="Bloquear o IP " + seg.client_ip + " (" + seg.pais.astype(str) + ") e revisar regras do WAF.",
                            perda_estimada=0.0))
    inc = pd.concat([inc, seg], ignore_index=True)
    return dict(df=df, sj=sj, des=des, rec=rec, t=t, atq=atq, inc=inc, ticket=ticket)


if not os.path.exists(CAMINHO):
    st.error("Arquivo dados/eventos.parquet não encontrado. Rode: python src/carga.py")
    st.stop()

P = preparar(os.path.getmtime(CAMINHO))
df, sj, des, rec, t, atq, inc = (P[k] for k in ["df", "sj", "des", "rec", "t", "atq", "inc"])

st.title("Análise de Incidentes")
st.caption(f"{len(df):,} eventos · {df.timestamp.min():%d/%m/%Y %H:%M} a {df.timestamp.max():%d/%m/%Y %H:%M} UTC · dataset {df.dataset_id.iloc[0]}".replace(",", "."))

abas = st.tabs(["Visão geral", "Tráfego e erros", "Latência", "Compras e receita", "Transação", "Segurança", "Incidentes"])

# 1 ---------------------------------------------------------------- Visão geral
with abas[0]:
    c = st.columns(5)
    c[0].metric("Eventos analisados", f"{len(df):,}".replace(",", "."))
    c[1].metric("Taxa de erro 5xx", f"{(df.status >= 500).mean():.2%}")
    c[2].metric("Receita", brl(rec.order_value.sum()))
    c[3].metric("Perda estimada em incidentes", brl(inc.perda_estimada.sum()))
    c[4].metric("Incidentes detectados", len(inc))
    st.subheader("Saúde dos serviços")
    m = sj.pivot(index="service", columns="janela", values="degradada").astype(float)
    fig = go.Figure(go.Heatmap(z=m.values, x=m.columns, y=m.index, showscale=False,
                               colorscale=[[0, "#2a2e37" if tema()["escuro"] else "#efefef"], [1, VERMELHO]]))
    st.plotly_chart(estilo(fig, 300), width="stretch")
    st.subheader("Prioridades")
    pr = inc.groupby("categoria").agg(ocorrencias=("titulo", "size"), minutos_afetados=("minutos", "sum"),
                                      perda_estimada=("perda_estimada", "sum"), acao=("acao", "first")).reset_index()
    pr["severidade"] = pr.categoria.map({"Pagamento": "Crítica", "Banco do catálogo": "Alta", "Segurança": "Média"})
    pr["perda_estimada"] = pr.perda_estimada.map(brl)
    pr.loc[pr.categoria == "Segurança", "acao"] = "Bloquear IPs atacantes e revisar regras do WAF."
    st.dataframe(pr[["categoria", "severidade", "ocorrencias", "minutos_afetados", "perda_estimada", "acao"]], hide_index=True, width="stretch")

# 2 ---------------------------------------------------------------- Tráfego e erros
with abas[1]:
    m = sj.pivot(index="service", columns="janela", values="taxa5")
    fig = go.Figure(go.Heatmap(z=m.values * 100, x=m.columns, y=m.index, colorscale=[[0, "#cce3fd"], [1, VERMELHO]],
                               colorbar=dict(title="% 5xx")))
    fig.update_layout(title="Taxa de erro 5xx por serviço (janelas de 5 min)")
    st.plotly_chart(estilo(fig, 320), width="stretch")
    fig = go.Figure()
    fig.add_scatter(x=t.timestamp, y=t.eventos, name="Eventos/min", line=dict(color=AZUL, width=1))
    fig.add_scatter(x=t.timestamp, y=t.base, name="Esperado (mediana 1 h)", line=dict(color=LARANJA, dash="dash"))
    q = t[t.desvio < -.3]
    fig.add_scatter(x=q.timestamp, y=q.eventos, mode="markers", name="Queda > 30%", marker=dict(color=VERMELHO, size=5))
    fig.update_layout(title="Tráfego por minuto")
    st.plotly_chart(estilo(fig, 380), width="stretch")
    r = df.groupby("service", observed=True).agg(eventos=("status", "size"), erros_5xx=("status", lambda s: (s >= 500).sum()),
                                                 erros_4xx=("status", lambda s: ((s >= 400) & (s < 500)).sum())).reset_index()
    r["taxa_5xx"] = (r.erros_5xx / r.eventos).map("{:.2%}".format)
    st.dataframe(r, hide_index=True, width="stretch")

# 3 ---------------------------------------------------------------- Latência
with abas[2]:
    svcs = list(sj.service.cat.categories) if hasattr(sj.service, "cat") else sorted(sj.service.unique())
    fig = make_subplots(rows=len(svcs), cols=1, shared_xaxes=True, subplot_titles=svcs, vertical_spacing=.03)
    for i, s in enumerate(svcs, 1):
        d = sj[sj.service == s]
        fig.add_scatter(x=d.janela, y=d.p99, line=dict(width=0), showlegend=False, row=i, col=1)
        fig.add_scatter(x=d.janela, y=d.p50, fill="tonexty", fillcolor="rgba(37,125,224,.2)", line=dict(width=0), showlegend=False, row=i, col=1)
        fig.add_scatter(x=d.janela, y=d.p95, line=dict(color=AZUL, width=1.2), name="p95", showlegend=(i == 1), row=i, col=1)
    fig.update_yaxes(title_text="ms")
    st.plotly_chart(estilo(fig, 190 * len(svcs)), width="stretch")
    st.caption("Linha = p95; faixa = p50 a p99 por janela de 5 minutos.")
    pc = df.groupby("service", observed=True).duration_ms.quantile([.5, .95, .99]).unstack().round(0).reset_index()
    pc.columns = ["service", "p50 (ms)", "p95 (ms)", "p99 (ms)"]
    st.dataframe(pc, hide_index=True, width="stretch")

# 4 ---------------------------------------------------------------- Compras e receita
with abas[3]:
    cont = des.desfecho.value_counts()
    c = st.columns(4)
    c[0].metric("Compras concluídas", f"{cont.get('Concluída', 0):,}".replace(",", "."))
    c[1].metric("Receita", brl(rec.order_value.sum()))
    c[2].metric("Ticket médio", brl(P["ticket"]))
    c[3].metric("Falhas de pagamento", f"{cont.get('Falha no pagamento', 0):,}".replace(",", "."))
    nomes = ["Pedidos recebidos", "Concluída", "Falha no pagamento", "Sem estoque", "Sem desfecho"]
    vals = [cont.get(n, 0) for n in nomes[1:]]
    fig = go.Figure(go.Sankey(node=dict(label=nomes, color=[AZUL, VERDE, VERMELHO, LARANJA, "#999999"]),
                              link=dict(source=[0] * 4, target=[1, 2, 3, 4], value=vals,
                                        color=["rgba(0,184,148,.3)", "rgba(220,60,61,.3)", "rgba(244,114,48,.3)", "rgba(150,150,150,.3)"])))
    fig.update_layout(title="Funil de pedidos")
    st.plotly_chart(estilo(fig, 340), width="stretch")
    rj = rec.set_index("timestamp").order_value.resample("30min").sum()
    fj = des[des.desfecho == "Falha no pagamento"].set_index("inicio").order_id.resample("30min").size()
    fig = make_subplots(rows=2, cols=1, shared_xaxes=True, subplot_titles=["Receita por 30 min (R$)", "Falhas de pagamento por 30 min"])
    fig.add_bar(x=rj.index, y=rj.values, marker_color=AZUL, row=1, col=1)
    fig.add_bar(x=fj.index, y=fj.values, marker_color=VERMELHO, row=2, col=1)
    fig.update_layout(showlegend=False)
    st.plotly_chart(estilo(fig, 460), width="stretch")

# 5 ---------------------------------------------------------------- Transação
with abas[4]:
    esc = st.selectbox("Desfecho do pedido", ["Falha no pagamento", "Sem estoque", "Concluída"])
    ids = des[des.desfecho == esc].order_id.head(300).tolist()
    oid = st.selectbox("Pedido (300 primeiros)", ids)
    if oid:
        tx = df[df.order_id == oid].sort_values("timestamp")
        tid = tx.trace_id.iloc[0]
        tx = df[df.trace_id == tid].sort_values("timestamp")
        st.write(f"**trace_id:** `{tid}`")
        t0 = tx.timestamp.min()
        tx = tx.assign(inicio=(tx.timestamp - t0).dt.total_seconds() * 1000, rot=tx.service.astype(str) + " · " + tx.event.astype(str))
        fig = go.Figure(go.Bar(y=tx.rot, x=tx.duration_ms.clip(lower=3), base=tx.inicio, orientation="h",
                               marker_color=[VERMELHO if s >= 500 else AZUL for s in tx.status]))
        fig.update_yaxes(autorange="reversed"); fig.update_xaxes(title="ms desde o início")
        st.plotly_chart(estilo(fig, 120 + 38 * len(tx)), width="stretch")
        st.dataframe(tx[["timestamp", "service", "event", "route", "status", "duration_ms", "order_value"]], hide_index=True, width="stretch")

# 6 ---------------------------------------------------------------- Segurança
with abas[5]:
    ev = df[df.client_ip.isin(atq.client_ip) & df.event.isin(A.EVENTOS_ATAQUE)]
    j = ev.assign(janela=ev.timestamp.dt.floor("15min")).groupby(["janela", "client_ip"]).size().reset_index(name="requisicoes")
    j = j.merge(atq[["client_ip", "ataque"]], on="client_ip")
    fig = px.scatter(j, x="janela", y="client_ip", size="requisicoes", color="ataque",
                     color_discrete_sequence=[AZUL, LARANJA, VERDE, "#8e6bd8"])
    fig.update_layout(title="IPs atacantes ao longo do tempo (janelas de 15 min)")
    st.plotly_chart(estilo(fig, 360), width="stretch")
    fl = df[df.event == "authentication_failed"]
    pct = fl.client_ip.isin(atq.client_ip).mean()
    st.info(f"{pct:.1%} das falhas de login vêm dos {len(atq)} IPs atacantes. "
            f"Logins com sucesso a partir deles: {int(df[(df.event == 'user_login_success') & df.client_ip.isin(atq.client_ip)].shape[0])}.")
    pico = ev.groupby(["client_ip", ev.timestamp.dt.floor("1min")]).size().groupby("client_ip").max().rename("pico_por_min")
    perf = atq.merge(pico, on="client_ip").drop(columns="agente")
    st.dataframe(perf, hide_index=True, width="stretch")

# 7 ---------------------------------------------------------------- Incidentes
with abas[6]:
    fig = px.timeline(inc, x_start="inicio", x_end="fim", y="categoria", color="categoria", color_discrete_map=CAT_COR)
    fig.update_layout(title="Linha do tempo dos incidentes", showlegend=False)
    st.plotly_chart(estilo(fig, 280), width="stretch")
    inc2 = inc.assign(rot=[f"#{i + 1} · {r.categoria} · {r.inicio:%d/%m %H:%M}" for i, r in inc.iterrows()])
    sel = st.selectbox("Incidente", inc2.rot)
    r = inc2[inc2.rot == sel].iloc[0]
    c = st.columns(4)
    c[0].metric("Categoria", r.categoria)
    c[1].metric("Duração", f"{r.minutos:.0f} min")
    c[2].metric("Serviço de origem", r.servico)
    c[3].metric("Perda estimada", brl(r.perda_estimada))
    st.write(f"**Início:** {r.inicio:%d/%m/%Y %H:%M} UTC · **Fim:** {r.fim:%d/%m/%Y %H:%M} UTC")
    if r.categoria == "Segurança":
        st.write(f"**Evidência:** {r.titulo}.")
    else:
        st.write(f"**Evidência:** {r.titulo}; p95 chegou a {r.p95_pico:,.0f} ms e a taxa de 5xx a {r.err5_pico:.0%}.".replace(",", "."))
    st.write(f"**Ação recomendada:** {r.acao}")
