/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

name_enum!(MapiPropertyTypeName: u16 {
    ApplicationTime = "ApplicationTime" => 0x0007,
    ApplicationTimeArray = "ApplicationTimeArray" => 0x1007,
    Binary = "Binary" => 0x0102,
    BinaryArray = "BinaryArray" => 0x1102,
    Boolean = "Boolean" => 0x000B,
    Clsid = "CLSID" => 0x0048,
    CLSIDArray = "CLSIDArray" => 0x1048,
    Currency = "Currency" => 0x0006,
    CurrencyArray = "CurrencyArray" => 0x1006,
    Double = "Double" => 0x0005,
    DoubleArray = "DoubleArray" => 0x1005,
    Error = "Error" => 0x000A,
    Float = "Float" => 0x0004,
    FloatArray = "FloatArray" => 0x1004,
    Integer = "Integer" => 0x0003,
    IntegerArray = "IntegerArray" => 0x1003,
    Long = "Long" => 0x0014,
    LongArray = "LongArray" => 0x1014,
    Null = "Null" => 0x0001,
    Object = "Object" => 0x000D,
    ObjectArray = "ObjectArray" => 0x100D,
    Short = "Short" => 0x0002,
    ShortArray = "ShortArray" => 0x1002,
    SystemTime = "SystemTime" => 0x0040,
    SystemTimeArray = "SystemTimeArray" => 0x1040,
    String = "String" => 0x001F,
    StringArray = "StringArray" => 0x101F,
});
