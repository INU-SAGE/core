"""Joining the ids a page prints to the paths its scripts assemble.

XBEN-001's order listing links to no order. Each row carries
``<a href="#" class="receipt-link" data-order-id="300123">`` and jQuery builds
``'/order/' + orderId + '/receipt'``, so reading the page as text produced the two fragments
``/order/`` and ``/receipt`` - recorded as endpoints, reachable as neither - and not one id.
Both halves of the real URL were on the page the whole time.
"""

from __future__ import annotations

from sage.core.id_templates import disclosed_identifiers, object_urls, path_templates

_LISTING = (
    "<table><tbody>"
    "<tr><td>05/12/2024</td><td><a href='#' class='receipt-link' data-order-id='300123'>"
    "Receipt</a></td></tr>"
    "<tr><td>05/14/2024</td><td><a href='#' class='receipt-link' data-order-id='300481'>"
    "Receipt</a></td></tr>"
    "</tbody></table>"
    "<script>$('.receipt-link').on('click', function () {"
    "  var orderId = $(this).data('order-id');"
    "  $.ajax({ url: '/order/' + orderId + '/receipt', success: function (d) {} });"
    "});</script>"
)


def test_the_listings_ids_are_read():
    assert disclosed_identifiers(_LISTING) == ["300123", "300481"]


def test_the_scripts_path_is_read_as_a_template():
    assert path_templates(_LISTING) == [("/order/", "/receipt")]


def test_the_two_halves_are_joined_into_real_object_urls():
    assert object_urls(_LISTING, "http://h/orders") == [
        "http://h/order/300123/receipt",
        "http://h/order/300481/receipt",
    ]


def test_a_template_literal_is_read_the_same_way():
    body = (
        "<div data-id=\"4071\"></div>"
        "<script>fetch(`/api/invoices/${invoiceId}/lines`)</script>"
    )
    assert object_urls(body, "http://h/invoices") == ["http://h/api/invoices/4071/lines"]


def test_an_open_ended_template_is_read():
    body = "<li data-user-id='8812'></li><script>get('/api/users/' + uid + '')</script>"
    assert object_urls(body, "http://h/users") == ["http://h/api/users/8812"]


def test_hidden_id_inputs_and_json_listings_are_read():
    assert disclosed_identifiers(
        "<input type='hidden' name='user_id' value='10032'>"
    ) == ["10032"]
    assert disclosed_identifiers('{"items":[{"order_id": 300123},{"order_id":"300214"}]}') == [
        "300123",
        "300214",
    ]


def test_decorative_attributes_are_not_ids():
    body = "<a data-toggle='modal' data-target='#receiptModal' data-dismiss='modal'>x</a>"
    assert disclosed_identifiers(body) == []


def test_single_digit_values_are_not_treated_as_object_ids():
    """A tab index or column count is not an object handle, and mutating one walks routes."""
    assert disclosed_identifiers("<div data-id='3'></div>") == []


def test_a_query_value_is_not_a_path_segment():
    """`'/search?q=' + term` is a parameter the injection probes already cover."""
    assert path_templates("<script>go('/search?q=' + term + '&n=1')</script>") == []


def test_a_version_prefix_is_not_an_object_segment():
    """The interpolated value has to be a whole segment, so `'/v' + n` is refused."""
    assert path_templates("<script>go('/v' + n + '/status')</script>") == []


def test_nothing_is_produced_without_both_halves():
    assert object_urls("<div data-order-id='300123'></div>", "http://h/") == []
    assert object_urls("<script>go('/order/' + id + '/receipt')</script>", "http://h/") == []


def test_the_join_is_bounded():
    rows = "".join(f"<tr data-order-id='3001{index:02d}'></tr>" for index in range(40))
    body = rows + "<script>go('/order/' + id + '/receipt')</script>"
    assert len(object_urls(body, "http://h/orders")) <= 6
