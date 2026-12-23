--
-- PostgreSQL database dump
--

\restrict pFwgd2GAIjEEi8TD6YzbH1nK18LIOBusP94t85nclgl7Dj4DdtULAMfhKjZJngP

-- Dumped from database version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)
-- Dumped by pg_dump version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: asset_software; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.asset_software (
    asset_id integer NOT NULL,
    software_id integer NOT NULL,
    installed_at timestamp without time zone DEFAULT now() NOT NULL
);


--
-- Name: assets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.assets (
    id integer NOT NULL,
    department_id integer NOT NULL,
    hostname character varying(100) NOT NULL,
    ip_address inet NOT NULL,
    asset_type character varying(40) NOT NULL,
    status character varying(20) DEFAULT 'active'::character varying NOT NULL,
    CONSTRAINT assets_asset_type_check CHECK (((asset_type)::text = ANY ((ARRAY['server'::character varying, 'workstation'::character varying, 'network'::character varying, 'container'::character varying])::text[]))),
    CONSTRAINT assets_status_check CHECK (((status)::text = ANY ((ARRAY['active'::character varying, 'maintenance'::character varying, 'decommissioned'::character varying])::text[])))
);


--
-- Name: assets_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.assets_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: assets_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.assets_id_seq OWNED BY public.assets.id;


--
-- Name: departments; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.departments (
    id integer NOT NULL,
    name character varying(120) NOT NULL,
    code character varying(16) NOT NULL
);


--
-- Name: departments_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.departments_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: departments_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.departments_id_seq OWNED BY public.departments.id;


--
-- Name: findings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.findings (
    id integer NOT NULL,
    asset_id integer NOT NULL,
    vulnerability_id integer NOT NULL,
    status character varying(20) DEFAULT 'open'::character varying NOT NULL,
    detected_at timestamp without time zone DEFAULT now() NOT NULL,
    CONSTRAINT findings_status_check CHECK (((status)::text = ANY ((ARRAY['open'::character varying, 'in_progress'::character varying, 'patched'::character varying, 'accepted'::character varying])::text[])))
);


--
-- Name: findings_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.findings_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: findings_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.findings_id_seq OWNED BY public.findings.id;


--
-- Name: software; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.software (
    id integer NOT NULL,
    name character varying(100) NOT NULL,
    version character varying(40) NOT NULL,
    vendor character varying(100) NOT NULL
);


--
-- Name: software_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.software_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: software_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.software_id_seq OWNED BY public.software.id;


--
-- Name: vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vulnerabilities (
    id integer NOT NULL,
    software_id integer NOT NULL,
    cve_id character varying(25) NOT NULL,
    title character varying(200) NOT NULL,
    severity character varying(15) NOT NULL,
    cvss_score numeric(3,1) NOT NULL,
    CONSTRAINT vulnerabilities_cvss_score_check CHECK (((cvss_score >= 0.0) AND (cvss_score <= 10.0))),
    CONSTRAINT vulnerabilities_severity_check CHECK (((severity)::text = ANY ((ARRAY['low'::character varying, 'medium'::character varying, 'high'::character varying, 'critical'::character varying])::text[])))
);


--
-- Name: vulnerabilities_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.vulnerabilities_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: vulnerabilities_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.vulnerabilities_id_seq OWNED BY public.vulnerabilities.id;


--
-- Name: assets id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets ALTER COLUMN id SET DEFAULT nextval('public.assets_id_seq'::regclass);


--
-- Name: departments id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.departments ALTER COLUMN id SET DEFAULT nextval('public.departments_id_seq'::regclass);


--
-- Name: findings id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.findings ALTER COLUMN id SET DEFAULT nextval('public.findings_id_seq'::regclass);


--
-- Name: software id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.software ALTER COLUMN id SET DEFAULT nextval('public.software_id_seq'::regclass);


--
-- Name: vulnerabilities id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities ALTER COLUMN id SET DEFAULT nextval('public.vulnerabilities_id_seq'::regclass);


--
-- Data for Name: asset_software; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.asset_software (asset_id, software_id, installed_at) FROM stdin;
1	1	2025-01-10 09:00:00
1	2	2025-01-10 09:15:00
1	4	2025-01-10 09:30:00
2	1	2025-02-01 11:00:00
2	3	2025-02-01 11:20:00
4	4	2025-03-05 14:00:00
5	5	2025-03-10 10:00:00
5	6	2025-03-10 10:30:00
6	1	2025-04-01 08:45:00
7	3	2025-04-12 16:00:00
\.


--
-- Data for Name: assets; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.assets (id, department_id, hostname, ip_address, asset_type, status) FROM stdin;
1	1	srv-web-01	10.10.1.10	server	active
2	1	srv-db-01	10.10.1.20	server	active
3	1	fw-core-01	10.10.0.1	network	active
4	2	dev-ws-01	10.10.2.15	workstation	active
5	2	ci-runner-01	10.10.2.50	container	maintenance
6	3	acc-ws-01	10.10.3.12	workstation	active
7	4	sec-siem-01	10.10.4.10	server	active
\.


--
-- Data for Name: departments; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.departments (id, name, code) FROM stdin;
1	Инфраструктура и сети	INFRA
2	Отдел разработки	DEV
3	Бухгалтерия	ACC
4	Информационная безопасность	SEC
\.


--
-- Data for Name: findings; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.findings (id, asset_id, vulnerability_id, status, detected_at) FROM stdin;
1	1	1	open	2026-11-01 10:00:00
2	1	3	in_progress	2026-11-02 12:30:00
3	1	5	open	2026-11-03 09:15:00
4	2	1	patched	2026-10-20 14:00:00
5	2	4	open	2026-11-05 16:40:00
6	4	5	open	2026-11-06 11:20:00
7	5	6	in_progress	2026-11-07 08:10:00
8	5	7	open	2026-11-07 08:25:00
9	6	2	accepted	2026-11-08 13:00:00
\.


--
-- Data for Name: software; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.software (id, name, version, vendor) FROM stdin;
1	OpenSSL	3.0.7	OpenSSL Project
2	nginx	1.22.1	F5
3	PostgreSQL	15.2	PGDG
4	OpenSSH	8.9p1	OpenBSD
5	Apache Log4j	2.14.1	Apache
6	Docker Engine	24.0.2	Docker Inc.
\.


--
-- Data for Name: vulnerabilities; Type: TABLE DATA; Schema: public; Owner: -
--

COPY public.vulnerabilities (id, software_id, cve_id, title, severity, cvss_score) FROM stdin;
1	1	CVE-2023-0286	Type confusion in X.400 address parsing	high	7.4
2	1	CVE-2023-0215	Use-after-free in BIO_new_NDEF	medium	5.9
3	2	CVE-2023-44487	HTTP/2 Rapid Reset DoS	high	7.5
4	3	CVE-2023-2454	Privilege escalation via schema creation	high	8.0
5	4	CVE-2023-38408	Remote code execution via ssh-agent	critical	9.8
6	5	CVE-2021-44228	Log4Shell remote code execution	critical	10.0
7	6	CVE-2024-21626	Container breakout via runc fd leak	high	8.6
\.


--
-- Name: assets_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.assets_id_seq', 7, true);


--
-- Name: departments_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.departments_id_seq', 4, true);


--
-- Name: findings_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.findings_id_seq', 9, true);


--
-- Name: software_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.software_id_seq', 6, true);


--
-- Name: vulnerabilities_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.vulnerabilities_id_seq', 7, true);


--
-- Name: asset_software asset_software_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_software
    ADD CONSTRAINT asset_software_pkey PRIMARY KEY (asset_id, software_id);


--
-- Name: assets assets_hostname_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_hostname_key UNIQUE (hostname);


--
-- Name: assets assets_ip_address_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_ip_address_key UNIQUE (ip_address);


--
-- Name: assets assets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_pkey PRIMARY KEY (id);


--
-- Name: departments departments_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.departments
    ADD CONSTRAINT departments_code_key UNIQUE (code);


--
-- Name: departments departments_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.departments
    ADD CONSTRAINT departments_name_key UNIQUE (name);


--
-- Name: departments departments_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.departments
    ADD CONSTRAINT departments_pkey PRIMARY KEY (id);


--
-- Name: findings findings_asset_id_vulnerability_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_asset_id_vulnerability_id_key UNIQUE (asset_id, vulnerability_id);


--
-- Name: findings findings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_pkey PRIMARY KEY (id);


--
-- Name: software software_name_version_vendor_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.software
    ADD CONSTRAINT software_name_version_vendor_key UNIQUE (name, version, vendor);


--
-- Name: software software_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.software
    ADD CONSTRAINT software_pkey PRIMARY KEY (id);


--
-- Name: vulnerabilities vulnerabilities_cve_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_cve_id_key UNIQUE (cve_id);


--
-- Name: vulnerabilities vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_pkey PRIMARY KEY (id);


--
-- Name: asset_software asset_software_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_software
    ADD CONSTRAINT asset_software_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: asset_software asset_software_software_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.asset_software
    ADD CONSTRAINT asset_software_software_id_fkey FOREIGN KEY (software_id) REFERENCES public.software(id) ON DELETE CASCADE;


--
-- Name: assets assets_department_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.assets
    ADD CONSTRAINT assets_department_id_fkey FOREIGN KEY (department_id) REFERENCES public.departments(id) ON DELETE RESTRICT;


--
-- Name: findings findings_asset_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_asset_id_fkey FOREIGN KEY (asset_id) REFERENCES public.assets(id) ON DELETE CASCADE;


--
-- Name: findings findings_vulnerability_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.findings
    ADD CONSTRAINT findings_vulnerability_id_fkey FOREIGN KEY (vulnerability_id) REFERENCES public.vulnerabilities(id) ON DELETE CASCADE;


--
-- Name: vulnerabilities vulnerabilities_software_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_software_id_fkey FOREIGN KEY (software_id) REFERENCES public.software(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--

\unrestrict pFwgd2GAIjEEi8TD6YzbH1nK18LIOBusP94t85nclgl7Dj4DdtULAMfhKjZJngP

