
# -*- coding: utf-8 -*-
"""
Верификация cim_anonymizer_v2:
- структура RDF/XML;
- rdf:about и rdf:resource;
- висячие ссылки;
- утечки идентификаторов;
- сохранность классов;
- статистика name;
- утечки в XML-текстах;
- утечки во вложениях;
- processing instructions (PI).
"""

import base64
import io
import os
import re
import zipfile
from collections import Counter
from lxml import etree


# ============================================================
# НАСТРОЙКИ
# ============================================================

RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
RDF_ABOUT = RDF + "about"
RDF_RESOURCE = RDF + "resource"
RDF_ROOT = RDF + "RDF"

INP = "./data/input.xml"
OUT = "./output/output.xml"

# None = проверить все вложения.
# Можно поставить 300 для ускоренной проверки.
MAX_ATTACHMENTS = None

LEAK_PROBES = [
    "Чулпаново", "Тимошкино", "Новошешминск", "Аксубаево",
    "Ивашкино", "Киязлы", "Тимерлик", "Mali", "Djikoroni",
    "Nikitin", "Vitaliy", "ck11user5", "ck11service",
    "customer_50007178", "Equivalent of Global Objects",
    "Штаб ЕЭСК",
]

FIO_RE = re.compile(
    r"\b[А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+ [А-ЯЁ][а-яё]+\b"
)

UUID_RE = re.compile(
    r"#_[0-9a-f]{8}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{12}\b",
    re.IGNORECASE
)

ATTACHMENT_NAMES = {
    "MonitelDiagram.image",
    "ACLineSegment.sections",
}

BASE64_NAMES = ATTACHMENT_NAMES


# ============================================================
# ОБЩИЕ ФУНКЦИИ
# ============================================================

def check_files():
    """Проверяет наличие исходного и выходного XML."""

    for path in (INP, OUT):
        if not os.path.isfile(path):
            raise FileNotFoundError(
                f"Файл не найден: {os.path.abspath(path)}"
            )


def local_name(elem):
    """Возвращает локальное имя XML-тега."""

    if isinstance(elem.tag, str):
        return etree.QName(elem).localname

    return ""


def iter_top(path):
    """
    Потоковое чтение непосредственных дочерних элементов rdf:RDF.

    После обработки каждого элемента освобождает память.
    """

    context = etree.iterparse(
        path,
        events=("end",),
        huge_tree=True,
        recover=False,
    )

    for _, elem in context:
        parent = elem.getparent()

        if parent is not None and parent.tag == RDF_ROOT:
            yield elem

            elem.clear()

            while elem.getprevious() is not None:
                del parent[0]


def iter_processing_instructions(path):
    """Читает processing instructions XML."""

    result = []

    for _, pi in etree.iterparse(
        path,
        events=("pi",),
        huge_tree=True,
    ):
        result.append((pi.target, pi.text or ""))

    return result


# ============================================================
# RDF:ABOUT
# ============================================================

def pass_abouts(path):
    """Собирает все rdf:about."""

    result = set()

    for elem in iter_top(path):
        about = elem.get(RDF_ABOUT)

        if about:
            result.add(about)

    return result


# ============================================================
# RDF:RESOURCE
# ============================================================

def pass_refs(path, abouts):
    """
    Проверяет все rdf:resource.

    Локальные ссылки вида #_UUID должны существовать
    среди rdf:about.
    """

    total = 0
    dangling = 0
    examples = []

    for elem in iter_top(path):
        for child in elem.iter():
            resource = child.get(RDF_RESOURCE)

            if not resource:
                continue

            total += 1

            if resource.startswith("#") and resource not in abouts:
                dangling += 1

                if len(examples) < 10:
                    examples.append(resource)

    return total, dangling, examples


# ============================================================
# КЛАССЫ И ИМЕНА
# ============================================================

def classes_and_names(path):
    """
    Собирает:
    - количество объектов каждого класса;
    - все значения свойств *.name.
    """

    classes = Counter()
    names = Counter()

    for elem in iter_top(path):
        classes[local_name(elem)] += 1

        for child in elem.iter():
            name = local_name(child)

            if (
                name.endswith(".name")
                and child.text
                and child.text.strip()
            ):
                names[child.text.strip()] += 1

    return classes, names


# ============================================================
# ПРОВЕРКА УТЕЧЕК В ТЕКСТАХ
# ============================================================

def check_text_leaks(path):
    """
    Проверяет все XML-тексты, независимо от их длины.

    Base64-вложения исключаются: они проверяются отдельно.
    """

    hits = Counter()
    fio_hits = []
    uuid_hits = []

    for elem in iter_top(path):
        for child in elem.iter():

            if not isinstance(child.tag, str):
                continue

            tag = local_name(child)

            if tag in BASE64_NAMES:
                continue

            texts = (child.text, child.tail)

            for value in texts:
                if not value:
                    continue

                for probe in LEAK_PROBES:
                    if probe.casefold() in value.casefold():
                        hits[probe] += 1

                for match in FIO_RE.findall(value):
                    if len(fio_hits) < 20:
                        fio_hits.append(match)

                for match in UUID_RE.findall(value):
                    if len(uuid_hits) < 20:
                        uuid_hits.append(match)

    return hits, fio_hits, uuid_hits


# ============================================================
# ПРОВЕРКА ВЛОЖЕНИЙ
# ============================================================

def decode_attachment(value):
    """
    Декодирует base64.

    Возвращает содержимое, пригодное для проверки.
    """

    try:
        return base64.b64decode(value, validate=False)
    except Exception:
        return None


def extract_attachment_text(raw, errors):
    """
    Извлекает текст из вложения.

    Поддерживает:
    - обычные текстовые/XML-вложения;
    - ZIP-архивы с XML/TXT-файлами.
    """

    if raw.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                for name in archive.namelist():

                    if name.lower().endswith((".xml", ".txt")):
                        try:
                            yield archive.read(name).decode(
                                "utf-8",
                                errors="ignore"
                            )
                        except Exception:
                            errors["zip_read_error"] += 1

        except zipfile.BadZipFile:
            errors["zip_error"] += 1

        return

    # Обычное содержимое.
    yield raw.decode("utf-8", errors="ignore")


def check_attachments(path):
    """
    Проверяет вложения.

    По умолчанию проверяются ВСЕ вложения.
    Если MAX_ATTACHMENTS = 300, проверяются первые 300.
    """

    checked = 0
    bad = Counter()
    errors = Counter()

    for elem in iter_top(path):

        for child in elem.iter():

            if local_name(child) not in ATTACHMENT_NAMES:
                continue

            if not child.text or len(child.text.strip()) < 100:
                continue

            if (
                MAX_ATTACHMENTS is not None
                and checked >= MAX_ATTACHMENTS
            ):
                return checked, bad, errors

            raw = decode_attachment(child.text.strip())

            if raw is None:
                errors["base64_error"] += 1
                continue

            checked += 1

            for txt in extract_attachment_text(raw, errors):

                for probe in LEAK_PROBES:
                    if probe.casefold() in txt.casefold():
                        bad[probe] += 1

    return checked, bad, errors


# ============================================================
# УТЕЧКИ ИДЕНТИФИКАТОРОВ
# ============================================================

def check_id_leaks(input_abouts, output_abouts):
    """
    Ищет идентификаторы, которые сохранились в выходном XML.
    """

    leaked = input_abouts & output_abouts

    examples = sorted(leaked)[:20]

    return len(leaked), examples


# ============================================================
# ОСНОВНАЯ ПРОВЕРКА
# ============================================================

def main():

    check_files()

    print("=" * 65)
    print("ВЕРИФИКАЦИЯ CIM ANONYMIZER V2")
    print("=" * 65)

    # --------------------------------------------------------
    # 1. Исходный файл
    # --------------------------------------------------------

    print("\n[1] Проверка исходного XML")

    print("  INPUT pass_abouts...")

    in_abouts = pass_abouts(INP)

    print("  INPUT refs...")

    in_total, in_dang, in_ex = pass_refs(
        INP,
        in_abouts
    )

    print(
        f"  about={len(in_abouts)}, "
        f"refs={in_total}, "
        f"висячих={in_dang}"
    )

    if in_dang:
        print("  Примеры:", in_ex)

    # --------------------------------------------------------
    # 2. Выходной файл
    # --------------------------------------------------------

    print("\n[2] Проверка выходного XML")

    print("  OUTPUT pass_abouts...")

    out_abouts = pass_abouts(OUT)

    print("  OUTPUT refs...")

    out_total, out_dang, out_ex = pass_refs(
        OUT,
        out_abouts
    )

    print(
        f"  about={len(out_abouts)}, "
        f"refs={out_total}, "
        f"висячих={out_dang}"
    )

    if out_dang:
        print("  Примеры:", out_ex)

    # --------------------------------------------------------
    # 3. Сравнение структуры
    # --------------------------------------------------------

    print("\n[3] Сравнение структуры")

    print(
        f"  Количество about совпадает: "
        f"{len(in_abouts) == len(out_abouts)}"
    )

    print(
        f"  Количество refs совпадает: "
        f"{in_total == out_total}"
    )

    # --------------------------------------------------------
    # 4. Утечки идентификаторов
    # --------------------------------------------------------

    print("\n[4] Утечки идентификаторов")

    leak_count, leak_examples = check_id_leaks(
        in_abouts,
        out_abouts
    )

    print(
        f"  Совпадающих идентификаторов: "
        f"{leak_count} из {len(out_abouts)}"
    )

    if leak_examples:
        print("  Примеры совпадений:")

        for value in leak_examples:
            print("   ", value)

    # --------------------------------------------------------
    # 5. Классы и имена
    # --------------------------------------------------------

    print("\n[5] Проверка классов и name")

    in_cls, in_names = classes_and_names(INP)
    out_cls, out_names = classes_and_names(OUT)

    print(
        f"  Классы совпадают: "
        f"{in_cls == out_cls}"
    )

    print(f"  Классов во входе: {len(in_cls)}")
    print(f"  Классов в выводе: {len(out_cls)}")

    if in_cls != out_cls:
        print("  Различия классов:")

        for cls in sorted(set(in_cls) | set(out_cls)):
            if in_cls[cls] != out_cls[cls]:
                print(
                    f"    {cls}: "
                    f"input={in_cls[cls]}, "
                    f"output={out_cls[cls]}"
                )

    print(
        f"  Уникальных name во входе: {len(in_names)}"
    )

    print(
        f"  Уникальных name в выводе: {len(out_names)}"
    )

    print(
        f"  Изменение количества: "
        f"{len(out_names) - len(in_names):+}"
    )

    # --------------------------------------------------------
    # 6. Утечки XML-текстов
    # --------------------------------------------------------

    print("\n[6] Утечки в XML-текстах")

    hits, fio_hits, uuid_hits = check_text_leaks(OUT)

    print(
        "  Совпадения с контрольными строками:",
        dict(hits) if hits else "нет"
    )

    print(
        "  Возможные ФИО:",
        fio_hits if fio_hits else "нет"
    )

    print(
        "  UUID-подобные идентификаторы:",
        uuid_hits if uuid_hits else "нет"
    )

    # --------------------------------------------------------
    # 7. Вложения
    # --------------------------------------------------------

    print("\n[7] Проверка вложений")

    checked, bad, errors = check_attachments(OUT)

    print(f"  Проверено вложений: {checked}")

    print(
        "  Остатки:",
        dict(bad) if bad else "нет"
    )

    print(
        "  Ошибки декодирования:",
        dict(errors) if errors else "нет"
    )

    if MAX_ATTACHMENTS is not None:
        print(
            f"  ВНИМАНИЕ: проверены только первые "
            f"{MAX_ATTACHMENTS} вложений"
        )

    # --------------------------------------------------------
    # 8. Processing Instructions
    # --------------------------------------------------------

    print("\n[8] Processing Instructions")

    in_pi = iter_processing_instructions(INP)
    out_pi = iter_processing_instructions(OUT)

    print(f"  PI во входном XML: {len(in_pi)}")
    print(f"  PI в выходном XML: {len(out_pi)}")
    print(f"  PI совпадают: {in_pi == out_pi}")

    # --------------------------------------------------------
    # 9. Пролог
    # --------------------------------------------------------

    print("\n[9] Пролог выходного XML")

    with open(OUT, "rb") as file:
        head = file.read(600)

    print(
        head.decode("utf-8", errors="replace")[:400]
    )

    # --------------------------------------------------------
    # 10. Итог
    # --------------------------------------------------------

    print("\n" + "=" * 65)
    print("ПРОВЕРКА ЗАВЕРШЕНА")
    print("=" * 65)

    problems = []

    if in_dang:
        problems.append("Висячие ссылки в исходнике")

    if out_dang:
        problems.append("Висячие ссылки в результате")

    if len(in_abouts) != len(out_abouts):
        problems.append("Изменилось количество объектов")

    if in_total != out_total:
        problems.append("Изменилось количество ссылок")

    if in_cls != out_cls:
        problems.append("Изменились классы или их количество")

    if leak_count:
        problems.append("Обнаружены совпадающие идентификаторы")

    if hits:
        problems.append("Обнаружены контрольные строки")

    if fio_hits:
        problems.append("Обнаружены возможные ФИО")

    if uuid_hits:
        problems.append("Обнаружены UUID-подобные идентификаторы")

    if bad:
        problems.append("Обнаружены остатки во вложениях")

    if errors:
        problems.append("Есть ошибки обработки вложений")

    if in_pi != out_pi:
        problems.append("Изменились Processing Instructions")

    if problems:
        print("\nТРЕБУЮТ ПРОВЕРКИ:")

        for problem in problems:
            print("  [!] ", problem)

    else:
        print("\nБазовые проверки пройдены.")


if __name__ == "__main__":
    main()
