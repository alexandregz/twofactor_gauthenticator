if (window.rcmail) {
	rcmail.addEventListener('init', function(evt) {

	  // elastic only: title as a fieldset/legend like core settings pages. Detected
	  // via the skin's own propform transformation (td.col-sm-*), which never happens
	  // in other skins, so they keep the boxtitle div untouched.
	  window.addEventListener('load', function() {
		  var $table = $('#twofactor_gauthenticator-form table.propform');
		  if (!$table.length || !$table.find('td.col-sm-2').length) return;
		  $('#layout-content > .header > .header-title').text('');
		  $table.wrap('<fieldset class="main">');
		  $table.before($('<legend>').text(rcmail.env.twofactor_title));
	  });

	  // existing secret: the QR row is already rendered by PHP
	  if ($('#2FA_qr_code').length) render2FAQr();

	  // ripped from PHPGansta/GoogleAuthenticator.php
		function createSecret(secretLength) {
			if(!secretLength) secretLength = 16;

			var lookupTable = new Array(
		            'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', //  7
		            'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', // 15
		            'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', // 23
		            'Y', 'Z', '2', '3', '4', '5', '6', '7' // 31
		            //'='  // padding char
		        );

			var secret = '';
			var random = new Uint8Array(secretLength);
			var cryptoapi = window.crypto || window.msCrypto; // Support IE11 for now
			cryptoapi.getRandomValues(random);
			for (var i = 0; i < secretLength; i++) {
				secret += lookupTable[random[i]%lookupTable.length];
			}
			return secret;
		}

		// build the QR code into #2FA_qr_code from the current secret (shared by
		// the page-load and fill-all-fields paths)
		function render2FAQr() {
			var url_qr_code_values = 'otpauth://totp/' +rcmail.env.twofactor_otpauth_label+ '?secret=' +$('#2FA_secret').get(0).value +'&issuer=RoundCube2FA%20'+window.location.hostname;
			new QRCode(document.getElementById("2FA_qr_code"), {
			    text: url_qr_code_values,
			    width: 200,
			    height: 200,
			    colorDark : "#000000",
			    colorLight : "#ffffff",
			    correctLevel : QRCode.CorrectLevel.M		// like charts.googleapis.com
			});
			$('#2FA_qr_code').prop('title', '');    // enjoy the silence (qrcode.js uses text to set title)

			// white frame to dark mode, only to img generated
			$('#2FA_qr_code').children('img').css({
							'background-color': '#fff',
							padding: '4px'
			});
		}

		// populate all fields
		function setup2FAfields() {
			if($('#2FA_secret').get(0).value) return;
			
			
			$('#twofactor_gauthenticator-form :input').each(function(){
				if($(this).get(0).type == 'password') $(this).get(0).type = 'text';
			});
			
			// secret button
			$('#2FA_create_secret').prop('id', '2FA_change_secret');
			$('#2FA_change_secret').get(0).value = rcmail.gettext('hide_secret', 'twofactor_gauthenticator');
			$('#2FA_change_secret').click(click2FA_change_secret);
			$('#2FA_change_secret').removeAttr('disabled');		// now we disable all buttons previosly and user needs to "setup_all_fields"

			$('#2FA_activate').prop('checked', true);
			$('#2FA_show_recovery_codes').get(0).value = rcmail.gettext('hide_recovery_codes', 'twofactor_gauthenticator');
			$('#2FA_show_recovery_codes').removeAttr('disabled');		// now we disable all buttons previosly and user needs to "setup_all_fields"

			$('#2FA_secret').get(0).value = createSecret();
			$("[name^='2FA_recovery_codes']").each(function() {
				$(this).get(0).value = createSecret(10);
			});
			
			// add qr-code before msg_infor
			$('#twofactor_gauthenticator-form table tr:last').before('<tr class="form-group row"><td class="title col-sm-2">' +rcmail.gettext('qr_code', 'twofactor_gauthenticator')+ '</td><td class="col-sm-9"><input type="button" class="button mainaction" style="width: auto" id="2FA_change_qr_code" value="'
					+rcmail.gettext('hide_qr_code', 'twofactor_gauthenticator')+ '"><div id="2FA_qr_code" style="display: none; margin-top: 10px;"></div></td></tr>');
			render2FAQr();
			$('#2FA_qr_code').slideDown();

			$('#2FA_change_qr_code').click(click2FA_change_qr_code);

			// disable save button. It needs check code to enabled again
			$('#2FA_setup_fields').prev().attr('disabled','disabled').attr('title', rcmail.gettext('check_code_to_activate', 'twofactor_gauthenticator'));
			alert(rcmail.gettext('check_code_to_activate', 'twofactor_gauthenticator'));
		}

	  $('#2FA_setup_fields').click(function(){
		  setup2FAfields();
	  });

	  // to show/hide secret
	  click2FA_change_secret = function(){
		  if($('#2FA_secret').get(0).type == 'text') {
			  $('#2FA_secret').get(0).type = 'password';
			  $('#2FA_change_secret').get(0).value = rcmail.gettext('show_secret', 'twofactor_gauthenticator');
		  }
		  else
		  {
			  $('#2FA_secret').get(0).type = 'text';
			  $('#2FA_change_secret').get(0).value = rcmail.gettext('hide_secret', 'twofactor_gauthenticator');
		  }
	  };
	  $('#2FA_change_secret').click(click2FA_change_secret);

	  // to show/hide recovery_codes
	  $('#2FA_show_recovery_codes').click(function(){

		  if($("[name^='2FA_recovery_codes']")[0].type == 'text') {
			  $("[name^='2FA_recovery_codes']").each(function() {
				  $(this).get(0).type = 'password';
			  });
			  $('#2FA_show_recovery_codes').get(0).value = rcmail.gettext('show_recovery_codes', 'twofactor_gauthenticator');
		  }
		  else {
			  $("[name^='2FA_recovery_codes']").each(function() {
				  $(this).get(0).type = 'text';
			  });
			  $('#2FA_show_recovery_codes').get(0).value = rcmail.gettext('hide_recovery_codes', 'twofactor_gauthenticator');
		  }
	  });

	  // to show/hide qr_code
	  click2FA_change_qr_code = function(){
		  if( $('#2FA_qr_code').is(':visible') ) {
			  $('#2FA_qr_code').slideUp();
			  $(this).get(0).value = rcmail.gettext('show_qr_code', 'twofactor_gauthenticator');
		  }
		  else {
			$('#2FA_qr_code').slideDown();
		  	$(this).get(0).value = rcmail.gettext('hide_qr_code', 'twofactor_gauthenticator');
		  }
	  }
	  $('#2FA_change_qr_code').click(click2FA_change_qr_code);

	  // create secret
	  $('#2FA_create_secret').click(function(){
		  $('#2FA_secret').get(0).value = createSecret();
	  });

		// ajax
		$('#2FA_check_code').click(function(){
			url = "./?_action=plugin.twofactor_gauthenticator-checkcode&code=" +$('#2FA_code_to_check').val() + '&secret='+$('#2FA_secret').val();
			$.post(url, function(data){
					alert(data);
					if(data == rcmail.gettext('code_ok', 'twofactor_gauthenticator'))
						$('#2FA_setup_fields').prev().removeAttr('disabled');
						
				});
		});

	  // Register commands (the settings nav entry comes from the settings_actions hook)
	  rcmail.register_command('plugin.twofactor_gauthenticator-save', function() {
		  if(!$('#2FA_secret').get(0).value) {
			  $('#2FA_secret').get(0).value = createSecret();
		  }
		  rcmail.gui_objects.twofactor_gauthenticatorform.submit();
	  }, true);
  });
}
