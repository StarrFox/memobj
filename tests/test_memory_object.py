import ctypes

from memobj import MemoryObject
from memobj.property import *


# TODO: why do I use this instead of ctypes.addressof?
def get_address_of_ctypes_obj(obj, pointer_format):
    return struct.unpack(pointer_format, bytes(ctypes.pointer(obj)))[0]


def test_simple_data(process):
    test_value = ctypes.c_int32(23)

    test_value_address = get_address_of_ctypes_obj(
        test_value, process.pointer_format_string
    )

    class Test(MemoryObject):
        other = SimpleData(0x0, format_string="i")

    test_instance = Test(address=test_value_address, process=process)

    assert test_instance.other == 23


def test_simple_data_pointer(process):
    test_value = ctypes.c_int32(23)
    pointer_to_test_value = ctypes.pointer(test_value)

    test_value_address = get_address_of_ctypes_obj(
        pointer_to_test_value, process.pointer_format_string
    )

    class Test(MemoryObject, replace=True):
        other = Pointer(0x0, SimpleData(format_string="i"))

    test_instance = Test(address=test_value_address, process=process)

    assert test_instance.other.from_memory_deref() == 23


def test_simple_data_dereffed_pointer(process):
    test_value = ctypes.c_int32(23)
    pointer_to_test_value = ctypes.pointer(test_value)

    test_value_address = get_address_of_ctypes_obj(
        pointer_to_test_value, process.pointer_format_string
    )

    class Test(MemoryObject, replace=True):
        other = DereffedPointer(0x0, SimpleData(format_string="i"))

    test_instance = Test(address=test_value_address, process=process)

    assert test_instance.other == 23


def test_nested_object(process):
    test_value = ctypes.c_int32(23)
    pointer_to_test_value = ctypes.pointer(test_value)

    # gets the address of the pointer
    test_value_address = get_address_of_ctypes_obj(
        pointer_to_test_value, process.pointer_format_string
    )

    class OtherTest(MemoryObject, replace=True):
        value = SimpleData(0x0, format_string="i")

    class Test(MemoryObject, replace=True):
        other: Pointer = Pointer(0x0, OtherTest)

    test_instance = Test(address=test_value_address, process=process)

    assert test_instance.other.from_memory_deref().value == 23


def test_nested_object_forward_ref(process):
    test_value = ctypes.c_int32(23)
    pointer_to_test_value = ctypes.pointer(test_value)

    # gets the address of the pointer
    test_value_address = get_address_of_ctypes_obj(
        pointer_to_test_value, process.pointer_format_string
    )

    class Test(MemoryObject, replace=True):
        other: Pointer = Pointer(0x0, "OtherTest")

    class OtherTest(MemoryObject, replace=True):
        value = SimpleData(0x0, format_string="i")

    test_instance = Test(address=test_value_address, process=process)

    assert test_instance.other.from_memory_deref().value == 23


def test_inline_object(process):
    test_values = (ctypes.c_int32 * 3)(23, 24, 25)
    test_values_address = ctypes.addressof(test_values)

    class OtherTest(MemoryObject, replace=True):
        value = SimpleData(0x0, format_string="i")

    class Test(MemoryObject, replace=True):
        other = OtherTest(0x4)

    class ChildTest(Test, replace=True):
        pass

    first = Test(address=test_values_address, process=process).other
    second = Test(address=test_values_address + 4, process=process).other
    child = ChildTest(address=test_values_address, process=process)

    assert first.value == 24
    assert second.value == 25
    assert child.other.value == 24


def test_object_with_own_address(process):
    test_value = ctypes.c_int32(23)
    pointer_to_test_value = ctypes.pointer(test_value)

    class OtherTest(MemoryObject, replace=True):
        value = SimpleData(0x0, format_string="i")

    class Test(MemoryObject, replace=True):
        pointer = Pointer(0x0, OtherTest)
        dereffed = DereffedPointer(0x0, OtherTest)

        @property
        def other(self):
            return self.pointer.from_memory_deref()

    class ChildTest(Test, replace=True):
        pass

    test_address = ctypes.addressof(pointer_to_test_value)

    for test_type in (Test, ChildTest):
        test_instance = test_type(address=test_address, process=process)

        assert test_instance.dereffed.value == 23
        assert test_instance.other.value == 23
