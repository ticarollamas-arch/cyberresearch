"""
hofhunt — Hall of Fame Hunter Suite (Google VRP · Meta Bug Bounty · HackerOne · Bugcrowd)
Criado por Ana Caroline Lamas · CyberHuntLab (cyberhuntlab.com.br)

Princípios de arquitetura:
1. Escopo e autorização primeiro (exclusões sempre vencem wildcards).
2. Evidência antes de alarme (suspeita != hipótese != achado reproduzível).
3. Zero dependências externas (100% biblioteca padrão do Python 3.9+).
4. Processamento local por padrão (HAR, APK, JS e relatórios ficam na sua máquina).
"""

__version__ = "1.0.0"
__author__ = "Ana Caroline Lamas · CyberHuntLab"
