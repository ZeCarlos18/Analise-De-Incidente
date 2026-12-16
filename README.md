# Análise de Incidentes

Painel (Streamlit + Plotly) que detecta incidentes em logs sintéticos de um e-commerce gerados no LogLab (https://assi.joseolinda.com.br/).

## Como rodar
```
pip install -r requirements.txt
# coloque o log .jsonl.gz em dados/
python src/carga.py          # gera dados/eventos.parquet
streamlit run src/painel.py  # http://localhost:8501
```
Abas: Visão geral, Tráfego e erros, Latência, Compras e receita, Transação, Segurança, Incidentes.
Os dados são sintéticos; o país dos IPs não é geolocalização real.
