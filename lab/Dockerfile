# Reproducible lab environment: JupyterLab + iamlogic + cvc5/Z3, plus the
# historical solver releases used in Exercise 4.
#
#   docker build -t iam-smt-lab .
#   docker run --rm -p 8888:8888 iam-smt-lab        # then open http://localhost:8888
FROM python:3.12-slim

RUN pip install --no-cache-dir "uv==0.11.16"
ENV UV_LINK_MODE=copy UV_PYTHON_INSTALL_DIR=/opt/python SOLVER_ZOO=/opt/solvers

WORKDIR /lab
COPY pyproject.toml ./
COPY iamlogic ./iamlogic
RUN uv pip install --system --no-cache -e ".[lab]"

# Old solver releases live in their own virtual environments (one needs Python 3.10,
# which uv downloads), so they never interfere with the main environment.
COPY tools ./tools
RUN tools/install_old_solvers.sh && uv cache clean

COPY . .

EXPOSE 8888
CMD ["jupyter", "lab", "--ip=0.0.0.0", "--port=8888", "--no-browser", "--allow-root", \
     "--ServerApp.token=", "--ServerApp.root_dir=/lab"]
