# Defesa Técnica — Gerador de Certificado Digital Simulado (ICP-Brasil)

---

## 1. Visão Geral do Projeto

Este script Python gera um **par de chaves RSA** e um **certificado digital X.509 autoassinado**, simulando a estrutura de um certificado da ICP-Brasil (Infraestrutura de Chaves Públicas Brasileira) para fins **exclusivamente educacionais**.

O programa é executado em três etapas principais:

```
[1/3] Geração do par de chaves RSA (4096 bits)
[2/3] Criação do certificado X.509
[3/3] Salvamento dos arquivos .PEM com proteção por senha
```

---

## 2. Por que X.509?

O **X.509** é o padrão internacional (definido pela ITU-T e adotado pelo RFC 5280) para estruturação de certificados digitais de chave pública. É o padrão utilizado em:

- **HTTPS/TLS** (certificados de sites)
- **Assinatura digital de documentos** (como na ICP-Brasil)
- **Autenticação de usuários** (Smart Cards, e-CPF, e-CNPJ)
- **E-mail seguro (S/MIME)**

### Por que não outro formato?

| Formato | Uso | Motivo de não usar aqui |
|--------|-----|------------------------|
| PGP/OpenPGP | E-mail, Git | Ecossistema diferente, não usado em PKI corporativa |
| SSH Keys | Acesso remoto | Sem estrutura de identidade (nome, organização, validade) |
| **X.509** | PKI, TLS, ICP-Brasil | **Padrão universal de certificação digital** |

O X.509 foi escolhido porque a ICP-Brasil — e todo o sistema brasileiro de certificação digital (e-CPF, e-CNPJ, NF-e) — é baseado nesse padrão. O certificado carrega **identidade, validade, uso permitido e assinatura** em uma estrutura padronizada e auditável.

---

## 3. Criptografia RSA — Como Funciona

### O que é RSA?

RSA (Rivest–Shamir–Adleman) é um algoritmo de criptografia assimétrica. Ele gera **dois números matematicamente relacionados**:

- **Chave Privada** → fica com o titular, nunca é compartilhada
- **Chave Pública** → pode ser distribuída livremente

A relação entre elas é baseada na dificuldade computacional de fatorar o produto de dois números primos muito grandes.

### Por que 4096 bits?

```python
KEY_SIZE = 4096
```

| Tamanho | Segurança estimada | Uso recomendado |
|---------|-------------------|----------------|
| 1024 bits | Quebrado | Não usar |
| 2048 bits | Até ~2030 | Mínimo aceitável |
| **4096 bits** | **Longo prazo** | **Recomendado pela ICP-Brasil** |

A ICP-Brasil exige no mínimo **2048 bits** para certificados emitidos. O uso de **4096 bits** neste projeto oferece margem de segurança maior, especialmente considerando avanços computacionais futuros.

### Por que expoente público 65537?

```python
PUBLIC_EXPONENT = 65537
```

O expoente público `65537` (= 2¹⁶ + 1) é o valor padrão da indústria porque:

1. É um número primo de Fermat, o que garante propriedades matemáticas seguras
2. É grande o suficiente para evitar ataques de expoente pequeno
3. É pequeno o suficiente para tornar a **cifragem eficiente** (apenas 17 operações de bit)
4. É usado por OpenSSL, Java, Python cryptography e praticamente toda implementação moderna

---

## 4. Onde as Chaves São Geradas

```python
# Linha 40-44 — gerar_certificado.py
chave = rsa.generate_private_key(
    public_exponent=PUBLIC_EXPONENT,
    key_size=key_size,
    backend=default_backend()
)
```

**A geração ocorre inteiramente na memória RAM da máquina local**, usando a biblioteca `cryptography` do Python. O processo é:

1. O sistema operacional fornece **entropia aleatória** criptograficamente segura (via `/dev/urandom` no Linux/macOS ou `CryptGenRandom` no Windows)
2. A biblioteca `cryptography` utiliza o backend **OpenSSL** internamente (via `default_backend()`)
3. OpenSSL gera dois números primos aleatórios `p` e `q`
4. Calcula `n = p × q` (módulo RSA)
5. Deriva as chaves pública e privada a partir de `n`, `e` e `d`

**Importante:** A chave privada **nunca sai da memória** até ser salva de forma cifrada no arquivo `private_key.pem`.

---

## 5. Estrutura do Certificado X.509

### 5.1 Campos de Identidade (Subject / Issuer)

```python
nome = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME,           "BR"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Tocantins"),
    x509.NameAttribute(NameOID.LOCALITY_NAME,          "Palmas"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME,      "Organização Simulada da Ulbra"),
    x509.NameAttribute(NameOID.COMMON_NAME,            "Usuário ICP-Brasil"),
    x509.NameAttribute(NameOID.EMAIL_ADDRESS,          "usuario@simulado.br"),
])
```

| Campo | OID | Valor | Significado |
|-------|-----|-------|-------------|
| `COUNTRY_NAME` | 2.5.4.6 | BR | País do titular |
| `STATE_OR_PROVINCE_NAME` | 2.5.4.8 | Tocantins | Estado |
| `LOCALITY_NAME` | 2.5.4.7 | Palmas | Cidade |
| `ORGANIZATION_NAME` | 2.5.4.10 | Organização Simulada da Ulbra | Empresa/instituição |
| `COMMON_NAME` | 2.5.4.3 | Usuário ICP-Brasil | Nome do titular |
| `EMAIL_ADDRESS` | 1.2.840.113549.1.9.1 | usuario@simulado.br | E-mail |

> **OID (Object Identifier):** São identificadores numéricos universais padronizados pela ISO que identificam cada campo do certificado X.509. Garantem interoperabilidade entre sistemas diferentes.

### 5.2 Validade

```python
agora     = datetime.datetime.now(datetime.timezone.utc)
expiracao = agora + datetime.timedelta(days=365)
```

O certificado é válido por **365 dias** a partir da geração. Datas são sempre em **UTC** (Coordinated Universal Time) conforme exigido pelo RFC 5280 para evitar ambiguidades de fuso horário.

### 5.3 Número de Série

```python
.serial_number(x509.random_serial_number())
```

Gerado **aleatoriamente** pela biblioteca. O RFC 5280 exige que cada certificado emitido por uma CA tenha número de série único. Em CAs reais, esse número é controlado em banco de dados; aqui é aleatorizado por ser um certificado único.

### 5.4 Por que Subject == Issuer?

```python
.subject_name(nome)
.issuer_name(nome)   # idêntico ao subject
```

Em certificados reais, o **Issuer** (emissor) é a **Autoridade Certificadora (AC)** que assinou o certificado — uma entidade diferente do titular. Aqui, como o certificado é **autoassinado** (self-signed), não existe uma AC externa. O titular assina o próprio certificado, tornando `Subject` e `Issuer` idênticos. Isso é válido para certificados raiz (Root CA) e para fins educacionais, mas **não é aceito por navegadores e sistemas de produção** sem configuração explícita de confiança.

---

## 6. Extensões X.509

As extensões são campos adicionais que determinam **como e para que o certificado pode ser usado**.

### 6.1 Basic Constraints (crítica)

```python
x509.BasicConstraints(ca=False, path_length=None), critical=True
```

| Parâmetro | Valor | Significado |
|-----------|-------|-------------|
| `ca=False` | False | Este certificado **não** é de uma Autoridade Certificadora |
| `path_length` | None | Não se aplica (só importa quando `ca=True`) |
| `critical=True` | True | Qualquer sistema que não entenda essa extensão deve rejeitar o certificado |

**Por que crítica?** Impede que este certificado seja usado para assinar outros certificados (prevenindo a criação de uma cadeia de confiança falsa).

### 6.2 Key Usage (crítica)

```python
x509.KeyUsage(
    digital_signature=True,    # Assinar documentos
    content_commitment=True,   # Não-repúdio (prova de autoria)
    key_encipherment=False,    # Cifrar chaves de sessão (não habilitado)
    data_encipherment=False,   # Cifrar dados diretamente (não habilitado)
    key_agreement=False,       # Diffie-Hellman (não habilitado)
    key_cert_sign=False,       # Assinar outros certificados (não habilitado)
    crl_sign=False,            # Assinar listas de revogação (não habilitado)
    encipher_only=False,
    decipher_only=False
), critical=True
```

Apenas dois usos são habilitados:

| Uso | Significado |
|-----|-------------|
| `digital_signature` | Permite assinar digitalmente documentos e transações |
| `content_commitment` | Garante **não-repúdio**: o signatário não pode negar que assinou |

Esse perfil corresponde ao **Tipo A1/A3** da ICP-Brasil, voltado para **assinatura digital de documentos** (NF-e, contratos, etc.).

### 6.3 Subject Alternative Name (não crítica)

```python
x509.SubjectAlternativeName([
    x509.RFC822Name(EMAIL)
]), critical=False
```

Associa o **endereço de e-mail** ao certificado. O tipo `RFC822Name` é o formato padronizado para endereços de e-mail em certificados X.509 (conforme RFC 2459). Marcada como não crítica pois sistemas que não suportam SAN ainda podem usar o campo `EMAIL_ADDRESS` do Subject.

---

## 7. Algoritmo de Assinatura — SHA-256

```python
.sign(chave_privada, hashes.SHA256(), default_backend())
```

O certificado é assinado usando **RSA com SHA-256** (identificado como `sha256WithRSAEncryption` no certificado).

### Por que SHA-256?

| Algoritmo | Status | Motivo |
|-----------|--------|--------|
| MD5 | Quebrado | Colisões encontradas em 2004 |
| SHA-1 | Depreciado | Colisão prática demonstrada em 2017 |
| **SHA-256** | **Seguro** | **Padrão atual da ICP-Brasil e da indústria** |
| SHA-512 | Mais seguro | Desnecessário para este uso |

O SHA-256 produz um **hash de 256 bits** do conteúdo do certificado. Esse hash é cifrado com a chave privada, formando a **assinatura digital**. Qualquer alteração no certificado invalida a assinatura.

---

## 8. Proteção da Chave Privada

### 8.1 Validação de Senha Forte

```python
if len(senha) < 8:                             # mínimo 8 caracteres
if not any(c.isupper() for c in senha):        # 1 maiúscula
if not any(c.islower() for c in senha):        # 1 minúscula
if not any(c.isdigit() for c in senha):        # 1 número
if not any(c in "!@#$%^&*..." for c in senha): # 1 especial
```

A senha deve satisfazer **todos os cinco critérios** simultaneamente. O sistema rejeita e repete o prompt enquanto a senha não for válida. A confirmação é solicitada para evitar erros de digitação.

### 8.2 Entrada Segura da Senha

```python
senha = getpass.getpass("...")
```

`getpass.getpass()` é a função padrão Python para entrada de senhas. Ela **não exibe caracteres na tela** (nem asteriscos) e desabilita o eco do terminal, impedindo que a senha seja capturada por qualquer processo que monitore a saída padrão.

### 8.3 Cifragem da Chave Privada

```python
chave_privada.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.BestAvailableEncryption(senha.encode())
)
```

| Parâmetro | Valor | Significado |
|-----------|-------|-------------|
| `Encoding.PEM` | PEM | Formato Base64 com cabeçalhos `-----BEGIN...-----` |
| `TraditionalOpenSSL` | PKCS#1 | Formato clássico compatível com OpenSSL |
| `BestAvailableEncryption` | AES-256-CBC | Cifra a chave com a melhor opção disponível na versão do OpenSSL instalado |

A senha é codificada em bytes (`senha.encode()`) antes de ser usada como chave de cifragem.

### 8.4 Permissões de Arquivo

```python
os.chmod(KEY_FILE, 0o600)
```

O arquivo `private_key.pem` recebe permissão **600 em octal** (notação Unix):

| Dígito | Quem | Permissão |
|--------|------|-----------|
| 6 | Dono | Leitura + Escrita |
| 0 | Grupo | Nenhuma |
| 0 | Outros | Nenhuma |

Isso impede que outros usuários do sistema leiam ou modifiquem a chave privada, mesmo que o arquivo seja criptografado.

---

## 9. Formato PEM

**PEM (Privacy-Enhanced Mail)** é um formato de codificação para dados criptográficos. Usa **Base64** com delimitadores de texto:

```
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAIIBQtJyqHRfLkCAgg
...
-----END ENCRYPTED PRIVATE KEY-----
```

```
-----BEGIN CERTIFICATE-----
MIIFKzCCBBOgAwIBAgIUYr7...
...
-----END CERTIFICATE-----
```

O formato PEM é universalmente suportado por OpenSSL, navegadores, servidores web, e ferramentas de segurança.

---

## 10. Arquivos Gerados

| Arquivo | Conteúdo | Proteção |
|---------|----------|----------|
| `private_key.pem` | Chave privada RSA 4096 bits cifrada | AES-256-CBC + senha + permissão 600 |
| `certificate.pem` | Certificado X.509 autoassinado | Público (sem proteção, pode ser distribuído) |

---

## 11. Biblioteca `cryptography` do Python

A biblioteca `cryptography` é mantida pela **Python Cryptographic Authority (PyCA)** e é considerada a implementação mais segura e moderna para Python. Internamente, ela faz chamadas ao **OpenSSL** via bindings C, garantindo:

- Implementações auditadas e amplamente testadas
- Suporte à **camada HAZardous MATerial (hazmat)**: primitivas criptográficas de baixo nível
- Abstrações de alto nível para casos comuns

**Por que não usar `ssl` ou `M2Crypto`?** O módulo `ssl` padrão do Python é focado em conexões de rede, não em geração de certificados. A biblioteca `cryptography` é a escolha padrão da comunidade para operações PKI em Python.

---

## 12. Fluxo Completo de Execução

```
Início
  │
  ├─► [1/3] rsa.generate_private_key(4096 bits, e=65537)
  │         └── Retorna: RSAPrivateKey (em memória)
  │
  ├─► [2/3] x509.CertificateBuilder()
  │         ├── subject_name  = nome do titular
  │         ├── issuer_name   = mesmo (autoassinado)
  │         ├── public_key    = chave pública derivada
  │         ├── serial_number = número aleatório
  │         ├── not_valid_before = agora (UTC)
  │         ├── not_valid_after  = agora + 365 dias (UTC)
  │         ├── add_extension: BasicConstraints (ca=False) [crítica]
  │         ├── add_extension: KeyUsage (assinatura + não-repúdio) [crítica]
  │         ├── add_extension: SubjectAlternativeName (e-mail) [não crítica]
  │         └── .sign(chave_privada, SHA256)
  │               └── Retorna: Certificate (em memória)
  │
  ├─► [3/3] Validação e coleta de senha forte
  │         ├── Cifra chave privada → private_key.pem (AES-256-CBC)
  │         ├── chmod 0o600 no private_key.pem
  │         └── Salva certificado → certificate.pem (sem cifragem)
  │
  └─► Exibe resumo do certificado gerado
```

---

## 13. Relação com a ICP-Brasil

A ICP-Brasil é a hierarquia oficial de certificação digital brasileira, composta por:

```
AC Raiz (ITIC/ITI)
  └── AC de 1º nível (Serasa, Certisign, etc.)
        └── AC de 2º nível
              └── Certificado do usuário final (e-CPF, e-CNPJ)
```

Este script **simula apenas o certificado do usuário final** (folha da hierarquia), com os campos estruturados conforme as normas da ICP-Brasil. Em um cenário real:

- A chave privada seria gerada dentro de um **HSM (Hardware Security Module)** ou **Smart Card**, nunca em software simples
- O certificado seria **assinado por uma AC credenciada**, não autoassinado
- Passaria por processo de **validação presencial** do titular (ICP-Brasil A3)

---

## 14. Limitações do Certificado Gerado

| Limitação | Motivo |
|-----------|--------|
| Autoassinado | Sem CA real → não reconhecido por sistemas de produção |
| Sem CRL/OCSP | Sem mecanismo de revogação |
| Sem CDP | Sem ponto de distribuição da CRL |
| Chave em software | Em produção, chave deve estar em HSM ou Smart Card |
| Dados fictícios | Não representa pessoa ou empresa real |

---

## 15. Possíveis Perguntas do Professor

**P: Por que usar RSA e não ECC (Elliptic Curve Cryptography)?**
R: RSA é o algoritmo amplamente suportado pela ICP-Brasil e pelas ferramentas mais comuns. ECC oferece chaves menores com segurança equivalente, mas a compatibilidade é menor em sistemas legados.

**P: O que é um certificado autoassinado?**
R: É um certificado onde o campo Issuer (emissor) é idêntico ao Subject (titular). O próprio titular assina o certificado com sua própria chave privada, sem a validação de uma Autoridade Certificadora externa.

**P: Como verificar o certificado gerado?**
R: Com o comando OpenSSL:
```bash
openssl x509 -in certificate.pem -text -noout
```

**P: Como visualizar a chave privada?**
R: (Requer a senha definida na geração)
```bash
openssl rsa -in private_key.pem -text -noout
```

**P: O que é não-repúdio (content_commitment)?**
R: É a propriedade que garante que o signatário não pode negar que assinou um documento. A assinatura digital com a chave privada, que só o titular possui, é a prova criptográfica de autoria.

**P: Por que SHA-256 e não SHA-512?**
R: SHA-256 oferece segurança suficiente para o uso atual (256 bits de resistência a colisão) e é o padrão da indústria. SHA-512 seria desnecessário e menos performático sem ganho prático de segurança no contexto de certificados.

**P: O que acontece se perder a senha da chave privada?**
R: A chave privada é irrecuperável. Seria necessário gerar um novo par de chaves e um novo certificado.
