# Образовательный стенд

Физический учебный стенд для практики **DevOps**: развёртывание и сопровождение **Kubernetes (k3s)** на bare metal (ПК + 2× Orange Pi Zero 3) — репликация, балансировка, хранилище, мониторинг, доставка образов.

В качестве **демонстрационного приложения** используется простое приложение `dns-filter` (показывает Deployment, Service, PVC, probes и метрики).

**Настройка оборудования, развёртывание кластера и команды** → **[Рекомендация по использованию стенда](https://drive.google.com/drive/folders/14Nu9jYLtaNtMqDectysylWkMSFoTaWYI?usp=drive_link)**

---

## Что отрабатывается на стенде

| Практика | Реализация в проекте |
|----------|----------------------|
| Multi-node кластер | k3s server + 2 agent (ARM) |
| Отказоустойчивость | 2 реплики, podAntiAffinity, probes, tolerations |
| Сеть bare metal | MetalLB (LoadBalancer) |
| Общее хранилище | NFS + PV/PVC (ReadWriteMany) |
| Observability | Prometheus, Grafana, node-exporter, `/metrics` |
| Доставка приложения | Docker-образ на agent, Git hook `post-receive` |
| Управление кластером | Kubernetes Dashboard |

## Состав репозитория

| Папка | Назначение |
|-------|------------|
| `configs/` | Манифесты инфраструктуры (MetalLB, NFS, мониторинг) |
| `configs/deploy/` | Шаблон Git hook |
| `dns-filter/` | Демо-приложение и его Deployment/Service/Dockerfile |

## Официальная документация

| Компонент | Ссылка |
|-----------|--------|
| **K3s** | https://docs.k3s.io/ |
| **Kubernetes** | https://kubernetes.io/docs/home/ |
| **kubectl** | https://kubernetes.io/docs/reference/kubectl/ |
| **MetalLB** | https://metallb.io/ |
| **NFS (экспорт в Linux)** | https://ubuntu.com/server/docs/service-nfs |
| **NFS provisioner (K8s)** | https://github.com/kubernetes-sigs/nfs-subdir-external-provisioner |
| **Prometheus** | https://prometheus.io/docs/introduction/overview/ |
| **Grafana** | https://grafana.com/docs/grafana/latest/ |
| **Kubernetes Dashboard** | https://kubernetes.io/docs/tasks/access-application-cluster/web-ui-dashboard/ |
| **Docker** | https://docs.docker.com/ |
| **Orange Pi (официальный сайт)** | http://www.orangepi.org/ |

## Стек

K3s · Kubernetes · MetalLB · NFS · Docker · Prometheus · Grafana · Kubernetes Dashboard · (демо-приложение на Python/Flask)

## Ограничения

Учебная среда: упрощённые пароли в манифестах, без полноценной безопасности API и секретов — только для лаборатории.